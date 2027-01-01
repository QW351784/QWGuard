#!/usr/bin/env python3
"""Verify the architecture of every binary artifact in a QWGuard release."""
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

VERSION = "1.4.0"


def fail(msg):
    raise SystemExit(f"release-binary-check: FAIL: {msg}")


def pe_machine(path):
    with open(path, "rb") as f:
        f.seek(0x3C)
        off = struct.unpack("<I", f.read(4))[0]
        f.seek(off)
        sig = f.read(4)
        if sig != b"PE\0\0":
            fail(f"{path}: bad PE signature")
        return struct.unpack("<H", f.read(2))[0]


def elf_machine(path_or_bytes):
    if isinstance(path_or_bytes, (bytes, bytearray)):
        data = bytes(path_or_bytes[:20])
    else:
        with open(path_or_bytes, "rb") as f:
            data = f.read(20)
    if data[:4] != b"\x7fELF":
        fail("not an ELF file")
    return struct.unpack_from("<H", data, 18)[0]


def macho_arches(data):
    if len(data) < 8:
        fail("too short for Mach-O")
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack(">I", data[4:8])[0]
        arches = []
        for i in range(nfat):
            if magic_be == 0xCAFEBABE:
                off = 8 + i * 20
            else:
                off = 8 + i * 32
            if off + 4 > len(data):
                fail("truncated fat Mach-O header")
            cputype = struct.unpack(">I", data[off:off + 4])[0]
            arches.append({0x01000007: "x86_64", 0x0100000C: "arm64"}.get(cputype, hex(cputype)))
        return arches
    magic_le = struct.unpack("<I", data[:4])[0]
    if magic_le in (0xFEEDFACF, 0xFEEDFACE):
        cputype = struct.unpack("<I", data[4:8])[0]
        return [{0x01000007: "x86_64", 0x0100000C: "arm64"}.get(cputype, hex(cputype))]
    fail(f"unknown Mach-O magic {data[:4].hex()}")


def check_windows(dist, name, want):
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    got = {0x8664: "x64", 0xAA64: "arm64"}.get(pe_machine(path), "unknown")
    if got != want:
        fail(f"{name}: want PE {want}, got {got}")


def tar_main_binary(tar):
    candidates = []
    for m in tar.getmembers():
        if m.isfile() and m.name.rstrip("/").endswith("/system_toolbox"):
            candidates.append(m)
    if not candidates:
        fail("tar.gz: no system_toolbox binary")
    return tar.extractfile(candidates[0]).read(20)


def check_linux_tar(dist, name, want):
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    with tarfile.open(path, "r:gz") as tar:
        head = tar_main_binary(tar)
    got = {0x3E: "x64", 0xB7: "arm64"}.get(elf_machine(head), "unknown")
    if got != want:
        fail(f"{name}: want ELF {want}, got {got}")


def check_linux_deb(dist, name, want):
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    tmp = tempfile.mkdtemp(prefix="qwdeb-")
    try:
        subprocess.run(["dpkg-deb", "-x", path, tmp], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        hits = []
        for root, _, files in os.walk(tmp):
            for fn in files:
                if fn == "system_toolbox":
                    hits.append(os.path.join(root, fn))
        if not hits:
            fail(f"{name}: no /usr/lib/qwguard/system_toolbox")
        got = {0x3E: "x64", 0xB7: "arm64"}.get(elf_machine(hits[0]), "unknown")
        if got != want:
            fail(f"{name}: want ELF {want}, got {got}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_macos_zip(dist, name, want):
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        exe = [n for n in names if n.endswith(".app/Contents/MacOS/system_toolbox")]
        lib = [n for n in names if n.endswith(".app/Contents/Frameworks/libtoolkit_native.dylib")]
        if not exe:
            fail(f"{name}: missing .app/Contents/MacOS/system_toolbox")
        if not lib:
            fail(f"{name}: missing libtoolkit_native.dylib")
        exe_arches = macho_arches(z.read(exe[0]))
        lib_arches = macho_arches(z.read(lib[0]))
    if want not in exe_arches:
        fail(f"{name}: app arch {exe_arches} lacks {want}")
    if want not in lib_arches:
        fail(f"{name}: dylib arch {lib_arches} lacks {want}")


def check_hap(dist, name):
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if "module.json" not in names and not any(n.endswith("/module.json") for n in names):
            fail(f"{name}: missing module.json")
        so = [n for n in names if n.endswith("libtoolkit_native.so")]
        if not so:
            fail(f"{name}: missing libtoolkit_native.so")
        got = elf_machine(z.read(so[0]))
    if got != 0xB7:
        fail(f"{name}: want HAP arm64 ELF, got machine {hex(got)}")


def main():
    dist = sys.argv[1] if len(sys.argv) > 1 else "dist"
    v = VERSION
    check_windows(dist, f"QWGuard-Setup-{v}.exe", "x64")
    check_windows(dist, f"QWGuard-Setup-task4-{v}.exe", "x64")
    check_windows(dist, f"QWGuard-Setup-{v}-arm64.exe", "arm64")

    check_linux_tar(dist, f"QWGuard-Linux-amd64-{v}.tar.gz", "x64")
    check_linux_deb(dist, f"QWGuard-Linux-amd64-{v}.deb", "x64")
    check_linux_tar(dist, f"QWGuard-Linux-arm64-{v}.tar.gz", "arm64")
    check_linux_deb(dist, f"QWGuard-Linux-arm64-{v}.deb", "arm64")

    check_macos_zip(dist, f"QWGuard-macOS-x64-{v}.zip", "x86_64")
    check_macos_zip(dist, f"QWGuard-macOS-arm64-{v}.zip", "arm64")

    check_hap(dist, f"QWGuard-{v}-ohos-arm64-signed.hap")
    print("binary-arch-ok: windows=x64/x64/arm64 linux=amd64/arm64(x2) macos=x64/arm64 hap=arm64")


if __name__ == "__main__":
    main()
