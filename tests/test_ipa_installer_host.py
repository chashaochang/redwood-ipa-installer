#!/usr/bin/env python3
"""Host regression test suite for redwood-ipa-installer.

Tests:
  1. Pure-C core unit tests (ZIP STORED/DEFLATED, ZIP64, path traversal, symlinks,
     XML + binary bplist00 parsing, Mach-O thin/FAT/cryptid, disk budget, JSON escaping).
  2. End-to-end rw-ipainst-helper subcommands (inspect, install, list, resign, uninstall)
     in an isolated temp sandbox with mock ldid / uicache / redwood_fpdec binaries.
  3. Static & packaging checks (plistlib validation, bash -n, icon PNG generator,
     rootless .deb + .tar.gz builder, zero PrivateFrameworks/timers/shell/CR audits).
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"


def detect_cc_flags() -> list[str]:
    base = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong"]
    with tempfile.TemporaryDirectory() as td:
        probe_c = Path(td) / "probe.c"
        probe_bin = Path(td) / "probe"
        probe_c.write_text("int main(void){return 0;}\n", encoding="utf-8")
        san = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        r = subprocess.run(["clang", *base, *san, str(probe_c), "-o", str(probe_bin)],
                           capture_output=True, text=True)
        if r.returncode == 0:
            print("Host compiler: clang + ASan + UBSan enabled")
            return base + san
    print("Host compiler: clang (-Wall -Wextra -Werror -fstack-protector-strong; ASan runtime unavailable on host)")
    return base


def make_thin_macho(
    cputype: int = 0x0100000C,
    cpusubtype: int = 2,
    cryptid: int | None = 0,
    with_cs: bool = True,
    extra_pad: int = 256,
) -> bytes:
    cmds = bytearray()
    ncmds = 0
    if cryptid is not None:
        cmds += struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x4000, cryptid, 0)
        ncmds += 1
    if with_cs:
        cmds += struct.pack("<IIII", 0x1D, 16, 0x8000, 0x200)
        ncmds += 1
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, cpusubtype, 2, ncmds, len(cmds), 0, 0)
    return hdr + bytes(cmds) + (b"\x00" * extra_pad)


def make_fat_macho(slices: list[tuple[int, int, bytes]]) -> bytes:
    nfat = len(slices)
    offset = 8 + nfat * 20
    offset = (offset + 15) & ~15
    arch_entries = bytearray()
    body = bytearray(b"\x00" * (offset - (8 + nfat * 20)))
    for cputype, cpusubtype, data in slices:
        arch_entries += struct.pack(">IIIII", cputype, cpusubtype, offset, len(data), 4)
        body += data
        offset += len(data)
        pad = (-offset) & 15
        body += b"\x00" * pad
        offset += pad
    return struct.pack(">II", 0xCAFEBABE, nfat) + bytes(arch_entries) + bytes(body)


def write_zip_entries(path: Path, entries: list[dict]) -> None:
    """Create a custom ZIP archive (supports STORED, DEFLATED, symlinks, custom raw names, and ZIP64)."""
    cd = bytearray()
    out = bytearray()

    for ent in entries:
        name_b = ent["name"] if isinstance(ent["name"], bytes) else ent["name"].encode("utf-8")
        data_b: bytes = ent.get("data", b"")
        method: int = ent.get("method", 8)
        mode: int = ent.get("mode", 0o100644)
        force_z64: bool = ent.get("force_z64", False)

        crc = zlib.crc32(data_b) & 0xFFFFFFFF
        if method == 8:
            comp_obj = zlib.compressobj(level=6, wbits=-zlib.MAX_WBITS)
            comp_b = comp_obj.compress(data_b) + comp_obj.flush()
        elif method == 0:
            comp_b = data_b
        else:
            raise ValueError(method)

        lhoff = len(out)
        extra_cd = bytearray()
        u32 = len(data_b)
        c32 = len(comp_b)
        l32 = lhoff
        if force_z64:
            z64_fields = struct.pack("<QQQ", len(data_b), len(comp_b), lhoff)
            extra_cd = struct.pack("<HH", 0x0001, len(z64_fields)) + z64_fields
            u32 = 0xFFFFFFFF
            c32 = 0xFFFFFFFF
            l32 = 0xFFFFFFFF

        out += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, method, 0, 0, crc,
            len(comp_b), len(data_b), len(name_b), 0,
        )
        out += name_b + comp_b

        ext_attr = (mode & 0xFFFF) << 16
        made_by = (3 << 8) | 30
        cd += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, made_by, 20, 0, method, 0, 0, crc,
            c32, u32, len(name_b), len(extra_cd), 0, 0, 0, ext_attr, l32,
        )
        cd += name_b + extra_cd

    cd_offset = len(out)
    out += cd
    use_z64_eocd = any(e.get("force_z64") for e in entries)
    if use_z64_eocd:
        z64_eocd_off = len(out)
        out += struct.pack(
            "<IQHHIIQQQQ",
            0x06064B50, 44, 45, 45, 0, 0,
            len(entries), len(entries), len(cd), cd_offset,
        )
        out += struct.pack("<IIQI", 0x07064B50, 0, z64_eocd_off, 1)
        out += struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
        )
    else:
        out += struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, len(entries), len(entries), len(cd), cd_offset, 0,
        )
    path.write_bytes(bytes(out))


def build_sample_ipa(
    path: Path,
    app_dir_name: str = "DemoApp.app",
    bundle_id: str = "com.example.demo",
    display_name: str = "Demo App",
    exec_name: str = "DemoApp",
    cryptid: int | None = 0,
    binary_plist: bool = False,
    with_nested_dylib: bool = True,
    with_symlink: bool = True,
    extra_entries: list[dict] | None = None,
) -> bytes:
    plist_dict = {
        "CFBundleDisplayName": display_name,
        "CFBundleName": display_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleExecutable": exec_name,
        "CFBundleShortVersionString": "2.3.4",
        "CFBundleVersion": "234",
        "MinimumOSVersion": "16.0",
        "CFBundleIcons": {
            "CFBundlePrimaryIcon": {
                "CFBundleIconFiles": ["AppIcon60x60"],
            }
        },
    }
    plist_bytes = plistlib.dumps(
        plist_dict,
        fmt=plistlib.FMT_BINARY if binary_plist else plistlib.FMT_XML,
    )
    main_bin = make_fat_macho([
        (0x0100000C, 0, make_thin_macho(0x0100000C, 0, cryptid=cryptid)),
        (0x0100000C, 0x80000002, make_thin_macho(0x0100000C, 0x80000002, cryptid=cryptid)),
    ])
    fake_png = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 2048)

    entries = [
        {"name": "Payload/", "data": b"", "method": 0, "mode": 0o040755},
        {"name": f"Payload/{app_dir_name}/", "data": b"", "method": 0, "mode": 0o040755},
        {"name": f"Payload/{app_dir_name}/Info.plist", "data": plist_bytes, "method": 8, "mode": 0o100644},
        {"name": f"Payload/{app_dir_name}/{exec_name}", "data": main_bin, "method": 8, "mode": 0o100755},
        {"name": f"Payload/{app_dir_name}/AppIcon60x60@2x.png", "data": fake_png, "method": 0, "mode": 0o100644},
        {"name": f"Payload/{app_dir_name}/_CodeSignature/CodeResources", "data": b"<plist/>", "method": 8, "mode": 0o100644},
        {"name": f"Payload/{app_dir_name}/embedded.mobileprovision", "data": b"prov", "method": 8, "mode": 0o100644},
    ]
    if with_nested_dylib:
        sub_dylib = make_thin_macho(0x0100000C, 0x80000002, cryptid=0)
        entries.append({
            "name": f"Payload/{app_dir_name}/Frameworks/Sub.framework/Sub",
            "data": sub_dylib,
            "method": 8,
            "mode": 0o100755,
        })
    if with_symlink:
        entries.append({
            "name": f"Payload/{app_dir_name}/Frameworks/Sub.framework/CurrentLink",
            "data": b"Sub",
            "method": 0,
            "mode": 0o120777,
        })
    if extra_entries:
        entries.extend(extra_entries)
    write_zip_entries(path, entries)
    return fake_png


def test_c_core_unit(cc_flags: list[str], td: Path) -> None:
    print("\n=== [Test 1] Pure-C rw_ipa_core.h unit tests ===")
    z64_ipa = td / "z64.ipa"
    plist_xml = plistlib.dumps({
        "CFBundleDisplayName": "A & B <Demo>",
        "CFBundleIdentifier": "com.test.z64",
        "CFBundleExecutable": "Z64Bin",
        "CFBundleShortVersionString": "1.0",
        "NestedDict": {"CFBundleIdentifier": "com.wrong.nested"},
    }, fmt=plistlib.FMT_XML)
    thin_arm64 = make_thin_macho(0x0100000C, 0, cryptid=0)
    write_zip_entries(z64_ipa, [
        {"name": "Payload/", "data": b"", "method": 0, "mode": 0o040755, "force_z64": True},
        {"name": "Payload/Z64.app/", "data": b"", "method": 0, "mode": 0o040755, "force_z64": True},
        {"name": "Payload/Z64.app/Info.plist", "data": plist_xml, "method": 8, "mode": 0o100644, "force_z64": True},
        {"name": "Payload/Z64.app/Z64Bin", "data": thin_arm64, "method": 0, "mode": 0o100755, "force_z64": True},
    ])

    bplist_ipa = td / "bplist.ipa"
    build_sample_ipa(
        bplist_ipa,
        app_dir_name="中文 App.app",
        bundle_id="com.test.zh",
        display_name="红魔工具箱",
        exec_name="ZhBin",
        cryptid=1,
        binary_plist=True,
    )

    c_test = td / "core_unit.c"
    c_bin = td / "core_unit"
    c_test.write_text(f"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "rw_ipa_core.h"

int main(void) {{
    /* 1. App name safety & protection */
    assert(rw_ipa_is_safe_app_name("Demo.app"));
    assert(rw_ipa_is_safe_app_name("红魔 工具.app"));
    assert(!rw_ipa_is_safe_app_name(".hidden.app"));
    assert(!rw_ipa_is_safe_app_name("a..b.app"));
    assert(!rw_ipa_is_safe_app_name("foo/bar.app"));
    assert(!rw_ipa_is_safe_app_name("foo\\\\bar.app"));
    assert(!rw_ipa_is_safe_app_name("NoExt"));
    assert(!rw_ipa_is_safe_app_name(".app"));
    assert(rw_ipa_is_protected_app_name("Sileo.app"));
    assert(rw_ipa_is_protected_app_name("sileo.app"));
    assert(rw_ipa_is_protected_app_name("RedwoodIPAInstaller.app"));
    assert(!rw_ipa_is_protected_app_name("MyApp.app"));

    /* 2. ZIP entry path & symlink traversal validation */
    assert(rw_ipa_validate_zip_entry_path("Payload/A.app/Info.plist", 24));
    assert(rw_ipa_validate_zip_entry_path("Payload/A.app/", 14));
    assert(!rw_ipa_validate_zip_entry_path("/etc/passwd", 11));
    assert(!rw_ipa_validate_zip_entry_path("Payload/../evil", 15));
    assert(!rw_ipa_validate_zip_entry_path("Payload/./evil", 14));
    assert(!rw_ipa_validate_zip_entry_path("Payload//evil", 13));
    assert(!rw_ipa_validate_zip_entry_path("Payload\\\\evil", 13));

    assert(rw_ipa_validate_symlink_target("Frameworks/A.framework/A", "Versions/A/A"));
    assert(rw_ipa_validate_symlink_target("Frameworks/A.framework/Headers/Foo.h", "../Versions/A/Headers/Foo.h"));
    assert(rw_ipa_validate_symlink_target("Frameworks/A", "a/../../outside"));
    assert(!rw_ipa_validate_symlink_target("LinkAtRoot", "../outside"));
    assert(!rw_ipa_validate_symlink_target("A", "a/../../outside"));
    assert(!rw_ipa_validate_symlink_target("Frameworks/A", "../../outside"));
    assert(!rw_ipa_validate_symlink_target("Frameworks/A", "a/../../../outside"));
    assert(!rw_ipa_validate_symlink_target("Frameworks/A", "/abs/path"));

    /* 3. Disk budget saturation & JSON escaping */
    assert(rw_ipa_required_disk_bytes(0ULL) == RW_IPA_DISK_MARGIN_BYTES);
    assert(rw_ipa_required_disk_bytes(UINT64_MAX) == UINT64_MAX);
    char jbuf[64];
    assert(rw_ipa_json_escape("a\\"b\\\\c\\n", jbuf, sizeof(jbuf)));
    assert(strcmp(jbuf, "a\\\\\\"b\\\\\\\\c\\\\n") == 0);

    /* 4. ZIP64 + nested-dict XML + XML entities + thin arm64 cryptid=0 */
    rw_ipa_inspect_t info;
    uint64_t df = 0, dt = 0;
    rw_ipa_err_t err = rw_ipa_inspect_archive("{z64_ipa.as_posix()}", "/tmp", NULL, &info, &df, &dt);
    assert(err == RW_IPA_OK);
    assert(strcmp(info.app_dir_name, "Z64.app") == 0);
    assert(strcmp(info.bundle_id, "com.test.z64") == 0);
    assert(strcmp(info.display_name, "A & B <Demo>") == 0);
    assert(info.macho.valid_macho && info.macho.has_arm64 && !info.macho.has_arm64e && !info.macho.is_encrypted);
    assert(dt > 0 && df > 0);

    /* 5. bplist00 UTF-16BE Chinese display name + FAT cryptid=1 */
    err = rw_ipa_inspect_archive("{bplist_ipa.as_posix()}", "/tmp", NULL, &info, &df, &dt);
    assert(err == RW_IPA_OK);
    assert(strcmp(info.app_dir_name, "中文 App.app") == 0);
    assert(strcmp(info.bundle_id, "com.test.zh") == 0);
    assert(strcmp(info.display_name, "红魔工具箱") == 0);
    assert(info.macho.valid_macho && info.macho.is_fat && info.macho.has_arm64 && info.macho.has_arm64e);
    assert(info.macho.is_encrypted);

    printf("CORE_UNIT_OK\\n");
    return 0;
}}
""", encoding="utf-8")

    subprocess.run(
        ["clang", *cc_flags, f"-I{SRC_DIR}", str(c_test), "-lz", "-o", str(c_bin)],
        check=True,
    )
    r = subprocess.run([str(c_bin)], capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError(f"core_unit failed rc={r.returncode}:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    assert "CORE_UNIT_OK" in r.stdout
    print("  PASS: rw_ipa_core.h unit tests")


def parse_helper_output(stdout: str) -> tuple[list[tuple[int, str]], dict | None, tuple[str, str] | None]:
    progs: list[tuple[int, str]] = []
    res: dict | None = None
    err: tuple[str, str] | None = None
    for ln in stdout.splitlines():
        if ln.startswith("PROGRESS "):
            parts = ln[9:].split(" ", 1)
            progs.append((int(parts[0]), parts[1] if len(parts) > 1 else ""))
        elif ln.startswith("RESULT "):
            res = json.loads(ln[7:])
        elif ln.startswith("ERROR "):
            parts = ln[6:].split(" ", 1)
            err = (parts[0], parts[1] if len(parts) > 1 else "")
    return progs, res, err


def test_helper_e2e(cc_flags: list[str], td: Path) -> None:
    print("\n=== [Test 2] rw-ipainst-helper end-to-end sandbox tests ===")
    helper_bin = td / "rw-ipainst-helper"
    extra_libs = ["-framework", "CoreFoundation"] if sys.platform == "darwin" else []
    subprocess.run(
        ["clang", *cc_flags, "-DRW_IPAINST_HOST_TEST", str(SRC_DIR / "rw_ipainst_helper.c"),
         *extra_libs, "-lz", "-o", str(helper_bin)],
        check=True,
    )

    apps_root = td / "jb_apps"
    user_apps_root = td / "user_apps"
    meta_root = td / "jb_meta"
    tmp_root = td / "tmp"
    log_path = td / "helper.log"
    bin_dir = td / "mock_bin"
    for d in (apps_root, user_apps_root, meta_root, tmp_root, bin_dir):
        d.mkdir(parents=True)

    # Protected existing Sileo.app + self app
    (apps_root / "Sileo.app").mkdir()
    (apps_root / "Sileo.app/Info.plist").write_bytes(plistlib.dumps({
        "CFBundleDisplayName": "Sileo",
        "CFBundleIdentifier": "org.coolstar.SileoStore",
        "CFBundleShortVersionString": "2.5.1",
    }))
    (apps_root / "RedwoodIPAInstaller.app").mkdir()
    (apps_root / "RedwoodIPAInstaller.app/Info.plist").write_bytes(plistlib.dumps({
        "CFBundleDisplayName": "IPA 安装器",
        "CFBundleIdentifier": "com.redwood.RedwoodIPAInstaller",
        "CFBundleShortVersionString": "1.0.0",
    }))

    ldid_log = td / "ldid_calls.log"
    uicache_log = td / "uicache_calls.log"
    mock_ldid = bin_dir / "ldid"
    mock_uicache = bin_dir / "uicache"
    mock_fpdec = bin_dir / "redwood_fpdec"

    mock_ldid.write_text(f"""#!/usr/bin/env python3
import sys, pathlib
log = pathlib.Path("{ldid_log.as_posix()}")
with log.open("a", encoding="utf-8") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
if len(sys.argv) >= 3 and sys.argv[1] == "-e":
    sys.stdout.write("<plist version=\\"1.0\\"><dict><key>get-task-allow</key><true/></dict></plist>\\n")
sys.exit(0)
""", encoding="utf-8")
    os.chmod(mock_ldid, 0o755)

    mock_uicache.write_text(f"""#!/usr/bin/env python3
import sys, pathlib
log = pathlib.Path("{uicache_log.as_posix()}")
with log.open("a", encoding="utf-8") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
sys.exit(0)
""", encoding="utf-8")
    os.chmod(mock_uicache, 0o755)

    # Mock redwood_fpdec: patches Mach-O cryptid=1 -> 0 in staged bundle
    mock_fpdec.write_text("""#!/usr/bin/env python3
import os, pathlib, struct, sys
bundle = None
for i, a in enumerate(sys.argv):
    if a == "--bundle" and i + 1 < len(sys.argv):
        bundle = pathlib.Path(sys.argv[i + 1])
assert bundle is not None and bundle.is_dir()
for p in bundle.rglob("*"):
    if p.is_file() and not p.is_symlink():
        data = bytearray(p.read_bytes())
        idx = data.find(struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x4000, 1, 0))
        while idx != -1:
            struct.pack_into("<I", data, idx + 16, 0)
            idx = data.find(struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x4000, 1, 0), idx + 24)
        p.write_bytes(bytes(data))
sys.exit(0)
""", encoding="utf-8")
    os.chmod(mock_fpdec, 0o755)

    env = os.environ.copy()
    env.update({
        "RW_IPAINST_APPS_ROOT": str(apps_root),
        "RW_IPAINST_USER_APPS_ROOT": str(user_apps_root),
        "RW_IPAINST_META_ROOT": str(meta_root),
        "RW_IPAINST_TMP_ROOT": str(tmp_root),
        "RW_IPAINST_LOG_PATH": str(log_path),
        "RW_IPAINST_LDID": str(mock_ldid),
        "RW_IPAINST_UICACHE": str(mock_uicache),
        "RW_IPAINST_FPDEC": str(mock_fpdec),
        "RW_IPAINST_DISK_PATH": str(td),
    })

    def run_helper(*args: str, check: bool = True):
        r = subprocess.run([str(helper_bin), *args], env=env, capture_output=True, text=True)
        if check and r.returncode != 0:
            raise AssertionError(f"helper {args} failed rc={r.returncode}:\n{r.stdout}\n{r.stderr}")
        return r.returncode, *parse_helper_output(r.stdout), r.stdout

    # 1. Inspect normal IPA + extract icon
    ipa1 = td / "测试 应用.ipa"
    expected_png = build_sample_ipa(
        ipa1,
        app_dir_name="测试 应用.app",
        bundle_id="com.demo.zhapp",
        display_name="测试应用",
        exec_name="DemoBin",
        cryptid=0,
    )
    icon_out = td / "out_icon.png"
    _, _, res, err, _ = run_helper("inspect", str(ipa1), "--extract-icon", str(icon_out))
    assert err is None and res is not None and res["ok"] is True
    assert res["app_dir"] == "测试 应用.app"
    assert res["display_name"] == "测试应用"
    assert res["bundle_id"] == "com.demo.zhapp"
    assert res["is_encrypted"] is False and res["icon_extracted"] is True
    assert icon_out.read_bytes() == expected_png

    # 2. Install normal IPA -> User container + verify legacy migration + _CodeSignature removed + ldid + uicache
    legacy_copy = apps_root / "测试 应用.app"
    legacy_copy.mkdir()
    (legacy_copy / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleDisplayName": "旧版测试",
        "CFBundleIdentifier": "com.demo.zhapp",
        "CFBundleShortVersionString": "1.0.0",
    }))
    _, progs, res, err, _ = run_helper("install", str(ipa1))
    assert err is None and res is not None and res["ok"] is True
    assert res["install_scope"] == "user"
    assert len(progs) >= 4 and progs[-1][0] == 100
    inst_dir = user_apps_root / "com.demo.zhapp" / "测试 应用.app"
    assert inst_dir.is_dir()
    assert not (apps_root / "测试 应用.app").exists(), "legacy copy was not migrated/removed"
    assert not (inst_dir / "_CodeSignature").exists()
    assert not (inst_dir / "embedded.mobileprovision").exists()
    assert (inst_dir / "Frameworks/Sub.framework/CurrentLink").is_symlink()
    assert os.readlink(inst_dir / "Frameworks/Sub.framework/CurrentLink") == "Sub"
    ldid_lines = ldid_log.read_text(encoding="utf-8").splitlines()
    assert any("-Icom.demo.zhapp" in ln and "DemoBin" in ln for ln in ldid_lines)
    assert any("Sub.framework/Sub" in ln and "-S" in ln for ln in ldid_lines)
    uc_lines = uicache_log.read_text(encoding="utf-8").splitlines()
    assert any(f"-u {legacy_copy}" in ln for ln in uc_lines)
    assert any(f"-p {inst_dir}" in ln and "-s" not in ln for ln in uc_lines)
    assert (meta_root / "测试 应用.app.json").is_file()
    meta = json.loads((meta_root / "测试 应用.app.json").read_text(encoding="utf-8"))
    assert meta["install_scope"] == "user" and meta["bundle_path"] == str(inst_dir)

    # 3. Update install with --delete-source
    _, _, res, _, _ = run_helper("install", str(ipa1), "--delete-source")
    assert res is not None and res["ok"] is True
    assert not ipa1.exists(), "--delete-source did not remove original IPA"

    # 4. List apps: skips RedwoodIPAInstaller.app, includes Sileo.app (system/protected) & 测试 应用.app (user/managed)
    _, _, res, _, _ = run_helper("list")
    assert res is not None and res["ok"] is True
    by_dir = {a["app_dir"]: a for a in res["apps"]}
    assert "RedwoodIPAInstaller.app" not in by_dir
    assert by_dir["Sileo.app"]["is_protected"] is True and by_dir["Sileo.app"]["install_scope"] == "system"
    assert by_dir["测试 应用.app"]["is_protected"] is False and by_dir["测试 应用.app"]["managed"] is True
    assert by_dir["测试 应用.app"]["install_scope"] == "user"

    # 5. Encrypted IPA blocked without --try-fpdec, succeeds with --try-fpdec
    enc_ipa = td / "encrypted.ipa"
    build_sample_ipa(enc_ipa, app_dir_name="EncApp.app", bundle_id="com.demo.enc", cryptid=1)
    rc, _, _, err, _ = run_helper("install", str(enc_ipa), check=False)
    assert rc != 0 and err is not None and err[0] == "ERR_ENCRYPTED_IPA"
    assert not (user_apps_root / "com.demo.enc").exists()

    rc, _, res, err, _ = run_helper("install", str(enc_ipa), "--try-fpdec")
    assert rc == 0 and err is None and res is not None and res["ok"] is True
    assert (user_apps_root / "com.demo.enc" / "EncApp.app").is_dir()

    # 6. Reject protected Sileo.app overwrite, resign, and uninstall
    sileo_ipa = td / "evil_sileo.ipa"
    build_sample_ipa(sileo_ipa, app_dir_name="Sileo.app", bundle_id="org.coolstar.SileoStore", cryptid=0)
    rc, _, _, err, _ = run_helper("install", str(sileo_ipa), check=False)
    assert rc != 0 and err is not None and err[0] == "ERR_PROTECTED_APP"
    rc, _, _, err, _ = run_helper("uninstall", "Sileo.app", check=False)
    assert rc != 0 and err is not None and err[0] == "ERR_PROTECTED_APP"
    rc, _, _, err, _ = run_helper("resign", "Sileo.app", check=False)
    assert rc != 0 and err is not None and err[0] == "ERR_PROTECTED_APP"

    # 7. Reject zip-slip & escaping symlink IPAs
    zipslip_ipa = td / "zipslip.ipa"
    build_sample_ipa(
        zipslip_ipa,
        app_dir_name="BadZip.app",
        cryptid=0,
        extra_entries=[{"name": "Payload/BadZip.app/../../pwned", "data": b"x", "method": 0, "mode": 0o100644}],
    )
    rc, _, _, err, _ = run_helper("install", str(zipslip_ipa), check=False)
    assert rc != 0 and err is not None and err[0] == "ERR_BAD_IPA"
    assert not (td / "pwned").exists()

    symescape_ipa = td / "symescape.ipa"
    build_sample_ipa(
        symescape_ipa,
        app_dir_name="BadSym.app",
        cryptid=0,
        extra_entries=[{"name": "Payload/BadSym.app/EscapeLink", "data": b"../../etc/passwd", "method": 0, "mode": 0o120777}],
    )
    rc, _, _, err, _ = run_helper("install", str(symescape_ipa), check=False)
    assert rc != 0 and err is not None and err[0] == "ERR_BAD_IPA"
    assert not (user_apps_root / "com.example.demo" / "BadSym.app").exists()

    # 8. Resign & Uninstall user apps + Home Screen external delete auto-prune + legacy uninstall
    ldid_log.write_text("", encoding="utf-8")
    _, _, res, err, _ = run_helper("resign", "EncApp.app")
    assert err is None and res is not None and res["ok"] is True
    assert "-Icom.demo.enc" in ldid_log.read_text(encoding="utf-8")

    # Simulate user deleting EncApp from Home Screen -> list auto-prunes stale metadata JSON
    shutil.rmtree(user_apps_root / "com.demo.enc")
    _, _, res, err, _ = run_helper("list")
    assert err is None and res is not None and res["ok"] is True
    assert "EncApp.app" not in {a["app_dir"] for a in res["apps"]}
    assert not (meta_root / "EncApp.app.json").exists(), "stale metadata was not pruned after external deletion"

    _, _, res, err, _ = run_helper("uninstall", "测试 应用.app")
    assert err is None and res is not None and res["ok"] is True
    assert not (user_apps_root / "com.demo.zhapp").exists()
    assert not (meta_root / "测试 应用.app.json").exists()
    assert any("-u " in ln and "测试 应用.app" in ln for ln in uicache_log.read_text(encoding="utf-8").splitlines())

    # Legacy app uninstall fallback under /var/jb/Applications
    leg_only = apps_root / "OldApp.app"
    leg_only.mkdir()
    (leg_only / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleDisplayName": "Old",
        "CFBundleIdentifier": "com.demo.old",
        "CFBundleShortVersionString": "1.0",
    }))
    _, _, res, err, _ = run_helper("uninstall", "OldApp.app")
    assert err is None and res is not None and res["ok"] is True
    assert not leg_only.exists()
    print("  PASS: rw-ipainst-helper end-to-end sandbox tests")


def test_static_and_packaging(td: Path) -> None:
    print("\n=== [Test 3] Static audits, icon generator & .deb/.tar.gz packaging ===")
    # 1. Plist validation
    info_pl = plistlib.loads((SRC_DIR / "Info.plist").read_bytes())
    assert info_pl["CFBundleIdentifier"] == "com.redwood.RedwoodIPAInstaller"
    assert info_pl["CFBundleDocumentTypes"][0]["LSHandlerRank"] == "Owner"
    assert "com.apple.itunes.ipa" in info_pl["CFBundleDocumentTypes"][0]["LSItemContentTypes"]
    assert info_pl["UTImportedTypeDeclarations"][0]["UTTypeTagSpecification"]["public.filename-extension"] == ["ipa"]
    for ent_name in ("entitlements_app.plist", "entitlements_helper.plist"):
        ent = plistlib.loads((SRC_DIR / ent_name).read_bytes())
        assert ent["com.apple.private.security.no-container"] is True
        assert ent["com.apple.private.security.no-sandbox"] is True
        assert ent["platform-application"] is True
    helper_ent = plistlib.loads((SRC_DIR / "entitlements_helper.plist").read_bytes())
    for key in (
        "com.apple.private.MobileContainerManager.allowed",
        "com.apple.private.security.storage.AppBundles",
        "com.apple.private.security.storage.AppDataContainers",
        "com.apple.private.security.storage.MobileContainerManager",
        "com.apple.private.security.storage.containers",
        "com.apple.lsapplicationworkspace.rebuildappdatabases",
        "com.apple.private.coreservices.canmaplsdatabase",
        "com.apple.private.coreservices.canunregisteredapplications",
        "com.apple.private.lsapplicationworkspace",
        "com.apple.private.InstallCoordination.allowed",
        "com.apple.private.InstallCoordination.uninstall",
        "com.apple.private.MobileInstallationHelperService.allowed",
    ):
        assert helper_ent[key] is True, f"Missing helper entitlement {key}"
    assert "Uninstall" in helper_ent["com.apple.private.mobileinstall.allowedSPI"]

    # 2. Shell script syntax checks
    for sh_name in ("build_macos.sh", "deploy_device.sh", "build_loh.sh"):
        subprocess.run(["bash", "-n", str(ROOT / "scripts" / sh_name)], check=True)

    # 3. Source redline & pure-LF audit
    for p in ROOT.rglob("*"):
        if ".git" in p.parts or p.is_dir():
            continue
        if p.suffix in (".c", ".h", ".m", ".plist", ".py", ".sh", ".md") or p.name == ".gitignore":
            raw = p.read_bytes()
            assert b"\r" not in raw, f"CR found in {p}"
    for src_p in SRC_DIR.iterdir():
        if src_p.suffix in (".c", ".h", ".m"):
            no_comments = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", src_p.read_text(encoding="utf-8"), flags=re.S))
            if src_p.name == "rw_ipainst_helper.c":
                assert not re.search(r"#\s*(include|import)\s*[<\"][^>\"]*PrivateFrameworks", no_comments), (
                    f"Forbidden PrivateFrameworks include in {src_p.name}"
                )
            else:
                assert "PrivateFrameworks" not in no_comments, f"Forbidden PrivateFrameworks in {src_p.name}"
            for bad in ("NSTimer", "dispatch_source_set_timer", "system(", "popen("):
                assert bad not in no_comments, f"Forbidden API {bad} in {src_p.name}"

    # 4. Icon generator + .deb/.tar.gz builder
    mock_app = td / "RedwoodIPAInstaller.app"
    mock_app.mkdir()
    subprocess.run([sys.executable, str(ROOT / "resources/gen_app_icon.py"), "--out-dir", str(mock_app)], check=True)
    for icon_name, exp_w in (("AppIcon60x60@2x.png", 120), ("AppIcon60x60@3x.png", 180)):
        png = (mock_app / icon_name).read_bytes()
        assert png[:8] == b"\x89PNG\r\n\x1a\n"
        w, h = struct.unpack(">II", png[16:24])
        assert (w, h) == (exp_w, exp_w)

    shutil.copy2(SRC_DIR / "Info.plist", mock_app / "Info.plist")
    (mock_app / "RedwoodIPAInstaller").write_bytes(b"MOCK_APP")
    (mock_app / "rw-ipainst-helper").write_bytes(b"MOCK_HELPER")

    deb_out = td / "pkg.deb"
    tar_out = td / "pkg.tar.gz"
    subprocess.run([
        sys.executable, str(ROOT / "scripts/make_deb.py"),
        "--app-dir", str(mock_app),
        "--deb-out", str(deb_out),
        "--tar-out", str(tar_out),
    ], check=True)

    with tarfile.open(tar_out, "r:gz") as tf:
        modes = {m.name: m.mode for m in tf.getmembers()}
        assert modes["Applications/RedwoodIPAInstaller.app/rw-ipainst-helper"] == 0o4755
        assert modes["Applications/RedwoodIPAInstaller.app/RedwoodIPAInstaller"] == 0o755
        assert "var/" not in modes

    deb_raw = deb_out.read_bytes()
    assert deb_raw.startswith(b"!<arch>\n")
    assert b"debian-binary" in deb_raw[:80]
    assert b"control.tar.gz" in deb_raw and b"data.tar.gz" in deb_raw
    # Extract data.tar.gz member from ar archive and verify setuid + ./var/jb prefix
    pos = 8
    members = {}
    while pos < len(deb_raw):
        hdr = deb_raw[pos : pos + 60]
        mname = hdr[:16].decode("ascii").strip()
        msize = int(hdr[48:58].decode("ascii").strip())
        mdata = deb_raw[pos + 60 : pos + 60 + msize]
        members[mname] = mdata
        pos += 60 + msize + (msize % 2)
    assert members["debian-binary"] == b"2.0\n"
    import io
    with tarfile.open(fileobj=io.BytesIO(members["control.tar.gz"]), mode="r:gz") as ctf:
        cnames = {m.name: m.mode for m in ctf.getmembers()}
        assert cnames["./postinst"] == 0o755 and cnames["./postrm"] == 0o755
        ctrl_txt = ctf.extractfile("./control").read().decode("utf-8")
        assert "Architecture: iphoneos-arm64" in ctrl_txt and "Depends: ldid, uikittools" in ctrl_txt
    with tarfile.open(fileobj=io.BytesIO(members["data.tar.gz"]), mode="r:gz") as dtf:
        dmodes = {m.name: m.mode for m in dtf.getmembers()}
        assert dmodes["./var/jb/Applications/RedwoodIPAInstaller.app/rw-ipainst-helper"] == 0o4755

    print("  PASS: static audits, PNG icons, .deb & .tar.gz verified")


def main() -> int:
    cc_flags = detect_cc_flags()
    with tempfile.TemporaryDirectory() as td_str:
        td = Path(td_str)
        test_c_core_unit(cc_flags, td)
        test_helper_e2e(cc_flags, td)
        test_static_and_packaging(td)
    print("\nALL_IPA_INSTALLER_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
