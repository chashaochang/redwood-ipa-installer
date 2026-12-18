#!/usr/bin/env python3
"""Pure-Python rootless .deb and .tar.gz packager for RedwoodIPAInstaller.app.

Zero dependency on dpkg-deb or GNU tar: preserves 04755 setuid-root mode on
rw-ipainst-helper and root:wheel (0:0) ownership across macOS and Linux.
"""
from __future__ import annotations

import argparse
import gzip
import io
import os
import tarfile
import time
from pathlib import Path

FIXED_MTIME = 1765000000
APP_NAME = "RedwoodIPAInstaller.app"
JB_APP_REL = f"var/jb/Applications/{APP_NAME}"

POSTINST_SH = """#!/var/jb/bin/sh
set -e
APP="/var/jb/Applications/RedwoodIPAInstaller.app"
if [ -f "$APP/rw-ipainst-helper" ]; then
    chown 0:0 "$APP/rw-ipainst-helper"
    chmod 04755 "$APP/rw-ipainst-helper"
fi
mkdir -p /private/var/jb/var/lib/rw_ipainst
chmod 0755 /private/var/jb/var/lib/rw_ipainst
if [ -x /var/jb/usr/bin/uicache ]; then
    /var/jb/usr/bin/uicache -p "$APP" >/dev/null 2>&1 || true
fi
exit 0
"""

POSTRM_SH = """#!/var/jb/bin/sh
case "$1" in
    remove|purge)
        if [ -x /var/jb/usr/bin/uicache ]; then
            /var/jb/usr/bin/uicache -u /var/jb/Applications/RedwoodIPAInstaller.app >/dev/null 2>&1 || true
        fi
        ;;
esac
exit 0
"""


def _make_ar_member(name: str, data: bytes, mtime: int) -> bytes:
    header = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if (len(data) % 2) == 1 else b""
    return header + data + pad


def _make_tar_gz(entries: list[tuple[str, int, bool, bytes]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=FIXED_MTIME) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for arcname, mode, is_dir, data in entries:
                ti = tarfile.TarInfo(name=arcname)
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "wheel"
                ti.mtime = FIXED_MTIME
                ti.mode = mode
                if is_dir:
                    ti.type = tarfile.DIRTYPE
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    ti.type = tarfile.REGTYPE
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _collect_app_entries(app_dir: Path, prefix: str) -> tuple[list[tuple[str, int, bool, bytes]], int]:
    entries: list[tuple[str, int, bool, bytes]] = []
    total_bytes = 0

    for root, dirs, files in os.walk(app_dir):
        dirs.sort()
        files.sort()
        rel_dir = Path(root).relative_to(app_dir)
        arc_dir = prefix if str(rel_dir) == "." else f"{prefix}/{rel_dir.as_posix()}"
        entries.append((f"{arc_dir}/", 0o755, True, b""))

        for fname in files:
            fpath = Path(root) / fname
            data = fpath.read_bytes()
            total_bytes += len(data)
            if fname == "rw-ipainst-helper":
                mode = 0o4755
            elif fname == "RedwoodIPAInstaller" or (fpath.stat().st_mode & 0o111):
                mode = 0o755
            else:
                mode = 0o644
            entries.append((f"{arc_dir}/{fname}", mode, False, data))

    return entries, total_bytes


def build_packages(
    app_dir: Path,
    version: str,
    deb_out: Path | None,
    tar_out: Path | None,
) -> None:
    if not (app_dir / "RedwoodIPAInstaller").is_file():
        raise FileNotFoundError(f"Missing RedwoodIPAInstaller binary in {app_dir}")
    if not (app_dir / "rw-ipainst-helper").is_file():
        raise FileNotFoundError(f"Missing rw-ipainst-helper binary in {app_dir}")
    if not (app_dir / "Info.plist").is_file():
        raise FileNotFoundError(f"Missing Info.plist in {app_dir}")

    if tar_out is not None:
        tar_out.parent.mkdir(parents=True, exist_ok=True)
        tar_entries = [
            ("Applications/", 0o755, True, b""),
        ]
        app_entries, _ = _collect_app_entries(app_dir, f"Applications/{APP_NAME}")
        tar_entries.extend(app_entries)
        tar_out.write_bytes(_make_tar_gz(tar_entries))
        print(f"wrote {tar_out} ({tar_out.stat().st_size} B)")

    if deb_out is not None:
        deb_out.parent.mkdir(parents=True, exist_ok=True)
        app_entries, total_bytes = _collect_app_entries(app_dir, f"./{JB_APP_REL}")
        installed_kb = max(1, (total_bytes + 1023) // 1024)

        control_text = (
            "Package: com.redwood.ipainstaller\n"
            "Name: IPA 安装器 (RedwoodIPAInstaller)\n"
            f"Version: {version}\n"
            "Architecture: iphoneos-arm64\n"
            "Description: 原生 iOS 26 IPA 安装器，支持 Safari/文件直接点击 .ipa 安装、文件选择、本地 ldid 自签与已装应用管理。\n"
            "Maintainer: NX789J-iOS26\n"
            "Author: NX789J-iOS26\n"
            "Section: Utilities\n"
            "Depends: ldid, uikittools\n"
            f"Installed-Size: {installed_kb}\n"
        ).encode("utf-8")

        control_tar_gz = _make_tar_gz([
            ("./", 0o755, True, b""),
            ("./control", 0o644, False, control_text),
            ("./postinst", 0o755, False, POSTINST_SH.encode("utf-8")),
            ("./postrm", 0o755, False, POSTRM_SH.encode("utf-8")),
        ])

        data_entries = [
            ("./", 0o755, True, b""),
            ("./var/", 0o755, True, b""),
            ("./var/jb/", 0o755, True, b""),
            ("./var/jb/Applications/", 0o755, True, b""),
        ] + app_entries
        data_tar_gz = _make_tar_gz(data_entries)

        now = int(time.time())
        deb_bytes = (
            b"!<arch>\n"
            + _make_ar_member("debian-binary", b"2.0\n", now)
            + _make_ar_member("control.tar.gz", control_tar_gz, now)
            + _make_ar_member("data.tar.gz", data_tar_gz, now)
        )
        deb_out.write_bytes(deb_bytes)
        print(f"wrote {deb_out} ({len(deb_bytes)} B)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build rootless .deb and .tar.gz for RedwoodIPAInstaller.app")
    ap.add_argument("--app-dir", required=True, help="Path to built RedwoodIPAInstaller.app")
    ap.add_argument("--version", default="1.0.0", help="Package version")
    ap.add_argument("--deb-out", default="", help="Output .deb file path")
    ap.add_argument("--tar-out", default="", help="Output .tar.gz file path")
    args = ap.parse_args()

    if not args.deb_out and not args.tar_out:
        ap.error("Specify at least one of --deb-out or --tar-out")

    build_packages(
        Path(args.app_dir),
        args.version,
        Path(args.deb_out) if args.deb_out else None,
        Path(args.tar_out) if args.tar_out else None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
