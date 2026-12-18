#!/usr/bin/env python3
"""Generate a Sileo-compatible flat APT repository from repo/debs/*.deb.

Pure Python stdlib implementation (no dpkg-scanpackages or apt-ftparchive needed).
"""
from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import lzma
import os
import sys
import tarfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPO_DIR = PROJECT_ROOT / "repo"
DEFAULT_ICON_URL = (
    "https://raw.githubusercontent.com/chashaochang/redwood-ipa-installer/main/repo/CydiaIcon.png"
)

CONTROL_TAR_MODES = {
    "control.tar.gz": "r:gz",
    "control.tar.xz": "r:xz",
    "control.tar.bz2": "r:bz2",
    "control.tar": "r:",
}


def _parse_ar_members(deb_bytes: bytes) -> dict[str, bytes]:
    if not deb_bytes.startswith(b"!<arch>\n"):
        raise ValueError("Not a valid ar archive (.deb)")
    members: dict[str, bytes] = {}
    pos = 8
    total = len(deb_bytes)
    while pos < total:
        if pos + 60 > total:
            raise ValueError(f"Truncated ar member header at offset {pos}")
        hdr = deb_bytes[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise ValueError(f"Invalid ar header trailer at offset {pos}: {hdr!r}")
        name = hdr[:16].decode("ascii", errors="strict").rstrip(" ").rstrip("/")
        size = int(hdr[48:58].decode("ascii", errors="strict").strip())
        data_start = pos + 60
        data_end = data_start + size
        if data_end > total:
            raise ValueError(f"Truncated ar member {name!r} payload")
        members[name] = deb_bytes[data_start:data_end]
        pos = data_end + (size % 2)
    return members


def _extract_deb_control(deb_bytes: bytes) -> str:
    members = _parse_ar_members(deb_bytes)
    for tar_name, tar_mode in CONTROL_TAR_MODES.items():
        if tar_name in members:
            with tarfile.open(fileobj=io.BytesIO(members[tar_name]), mode=tar_mode) as tf:
                for cand in ("./control", "control"):
                    try:
                        fobj = tf.extractfile(cand)
                    except KeyError:
                        fobj = None
                    if fobj is not None:
                        return fobj.read().decode("utf-8")
            raise FileNotFoundError(f"Missing control file inside {tar_name}")
    raise ValueError(f"Unsupported or missing control archive; found members: {sorted(members)}")


def _format_stanza(deb_path: Path, rel_filename: str, icon_url: str) -> str:
    deb_bytes = deb_path.read_bytes()
    control_raw = _extract_deb_control(deb_bytes).replace("\r\n", "\n")
    lines = [ln for ln in control_raw.rstrip("\n").split("\n")]

    has_icon = any(ln.startswith("Icon:") for ln in lines)
    lines.extend([
        f"Filename: {rel_filename}",
        f"Size: {len(deb_bytes)}",
        f"MD5sum: {hashlib.md5(deb_bytes).hexdigest()}",
        f"SHA1: {hashlib.sha1(deb_bytes).hexdigest()}",
        f"SHA256: {hashlib.sha256(deb_bytes).hexdigest()}",
        f"SHA512: {hashlib.sha512(deb_bytes).hexdigest()}",
    ])
    if icon_url and not has_icon:
        lines.append(f"Icon: {icon_url}")
    return "\n".join(lines)


def _gzip_deterministic(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def generate_repo(repo_dir: Path, icon_url: str) -> None:
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from resources.gen_app_icon import render_icon

    repo_dir.mkdir(parents=True, exist_ok=True)
    debs_dir = repo_dir / "debs"
    deb_files = sorted(debs_dir.glob("*.deb")) if debs_dir.is_dir() else []
    if not deb_files:
        raise FileNotFoundError(f"No .deb files found in {debs_dir}")

    # Generate 180x180 Cydia/Sileo repo icon
    icon_bytes = render_icon(180)
    (repo_dir / "CydiaIcon.png").write_bytes(icon_bytes)

    stanzas = [
        _format_stanza(deb_path, f"debs/{deb_path.name}", icon_url)
        for deb_path in deb_files
    ]
    packages_text = "\n\n".join(stanzas) + "\n\n"
    packages_bytes = packages_text.encode("utf-8")

    index_files: list[tuple[str, bytes]] = [
        ("Packages", packages_bytes),
        ("Packages.gz", _gzip_deterministic(packages_bytes)),
        ("Packages.bz2", bz2.compress(packages_bytes)),
        ("Packages.xz", lzma.compress(packages_bytes, format=lzma.FORMAT_XZ)),
    ]
    for fname, raw in index_files:
        (repo_dir / fname).write_bytes(raw)

    rfc2822_utc = time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime())
    release_lines = [
        "Origin: Redwood IPA Installer",
        "Label: Redwood IPA Installer",
        "Suite: stable",
        "Version: 1.0",
        "Codename: redwood",
        "Architectures: iphoneos-arm64",
        "Components: main",
        "Description: NX789J iOS 26 原生 IPA 安装器软件源",
        f"Date: {rfc2822_utc}",
    ]

    for field, algo in (
        ("MD5Sum", hashlib.md5),
        ("SHA1", hashlib.sha1),
        ("SHA256", hashlib.sha256),
        ("SHA512", hashlib.sha512),
    ):
        release_lines.append(f"{field}:")
        for fname, raw in index_files:
            release_lines.append(f" {algo(raw).hexdigest()} {len(raw):16d} {fname}")

    release_bytes = ("\n".join(release_lines) + "\n").encode("utf-8")
    (repo_dir / "Release").write_bytes(release_bytes)

    print(f"generated Sileo repo at {repo_dir} ({len(deb_files)} package(s))")
    for fname, raw in index_files:
        print(f"  {fname}: {len(raw)} B")
    print(f"  Release: {len(release_bytes)} B")
    print(f"  CydiaIcon.png: {len(icon_bytes)} B")


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate flat Sileo APT repository under repo/")
    ap.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR, help="Repository root directory")
    ap.add_argument("--icon-url", default=DEFAULT_ICON_URL, help="Default Icon URL injected into Packages")
    args = ap.parse_args()

    generate_repo(args.repo_dir, args.icon_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
