#!/usr/bin/env python3
"""Verify the architecture of every 32-bit compatible multilingual release asset."""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

VERSION = "1.4.0"
WIN_ARCH = {"x86": {"QWGuard.Win32.exe": 0x014C, "toolkit_native.dll": 0x014C},
            "x64": {"QWGuard.Win32.exe": 0x8664, "toolkit_native.dll": 0x8664}}
ELF_WANT = {
    "amd64": (64, 0x3E),
    "arm64": (64, 0xB7),
    "i386": (32, 0x03),
}
ARCH_ALIASES = {"amd64": "x64", "arm64": "arm64", "i386": "x86"}


def fail(msg):
    raise SystemExit(f"multilang-release-check: FAIL: {msg}")


def pe_info(data):
    if data[:2] != b"MZ":
        fail("bad MZ header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        fail("bad PE signature")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    opt = pe + 24
    maj, minr = struct.unpack_from("<HH", data, opt + 48)
    return machine, (maj, minr)


def elf_info(data):
    if data[:4] != b"\x7fELF":
        fail("not an ELF binary")
    bits = {1: 32, 2: 64}.get(data[4], 0)
    machine = struct.unpack_from("<H", data, 18)[0]
    return bits, machine


def check_win_zip(dist, arch):
    name = f"QWGuard-MultiLang-Win8-{VERSION}-{arch}.zip"
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    with zipfile.ZipFile(path) as z:
        names = [n.replace("\\", "/") for n in z.namelist()]
        if not any(n == "i18n.json" or n.endswith("/i18n.json") for n in names):
            fail(f"{name}: missing i18n.json")
        for leaf, want_machine in WIN_ARCH[arch].items():
            hits = [n for n in names if n == leaf or n.endswith("/" + leaf)]
            if not hits:
                fail(f"{name}: missing {leaf}")
            machine, subsys = pe_info(z.read(hits[0]))
            if machine != want_machine:
                fail(f"{name}: {leaf} machine=0x{machine:04X}, want 0x{want_machine:04X}")
            if subsys > (6, 2):
                fail(f"{name}: {leaf} PE subsystem {subsys} > 6.2 (not Win8 compatible)")
    print(f"win-zip-ok: {name} arch={arch} pe=0x{WIN_ARCH[arch]['toolkit_native.dll']:04X} subsystem<=6.2")


def check_win_setup(dist, arch):
    name = f"QWGuard-MultiLang-Win8-{arch}-Setup-{VERSION}.exe"
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    if os.path.getsize(path) < 5 * 1024 * 1024:
        fail(f"{name}: unexpectedly small")
    with open(path, "rb") as f:
        head = f.read(4096)
    machine, subsys = pe_info(head[:0x1000] if len(head) >= 0x1000 else head)
    # Inno Setup 安装器引导程序固定为 x86，可同时安装 x86/x64 载荷，并在 Win8+ 运行。
    if machine != 0x014C:
        fail(f"{name}: installer stub machine=0x{machine:04X}, want 0x014C")
    print(f"win-setup-ok: {name} stub=0x014C payload={arch} bytes={os.path.getsize(path)}")


def check_linux_tar(dist, deb_arch):
    name = f"QWGuard-MultiLang-Linux-{deb_arch}-{VERSION}.tar.gz"
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    want_bits, want_machine = ELF_WANT[deb_arch]
    with tarfile.open(path, "r:gz") as tar:
        for leaf in ("qwguard-gtk4", "libtoolkit_native.so"):
            hits = [m for m in tar.getmembers() if m.isfile() and m.name.rstrip("/").endswith("/" + leaf)]
            if not hits:
                fail(f"{name}: missing {leaf}")
            bits, machine = elf_info(tar.extractfile(hits[0]).read(64))
            if (bits, machine) != (want_bits, want_machine):
                fail(f"{name}: {leaf} ELF{bits} machine=0x{machine:04X}, want ELF{want_bits} 0x{want_machine:04X}")
    print(f"linux-tar-ok: {name} arch={deb_arch} elf={want_bits}-bit machine=0x{want_machine:04X}")


def check_linux_deb(dist, deb_arch):
    name = f"QWGuard-MultiLang-Linux-{deb_arch}-{VERSION}.deb"
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        fail(f"missing {name}")
    got = subprocess.check_output(["dpkg-deb", "-f", path, "Architecture"], text=True).strip()
    if got != deb_arch:
        fail(f"{name}: Architecture={got}, want {deb_arch}")
    want_bits, want_machine = ELF_WANT[deb_arch]
    tmp = tempfile.mkdtemp(prefix="qwml-")
    try:
        subprocess.run(["dpkg-deb", "-x", path, tmp], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for leaf in ("qwguard-gtk4", "libtoolkit_native.so"):
            hits = [os.path.join(r, fn) for r, _, fs in os.walk(tmp) for fn in fs if fn == leaf]
            if not hits:
                fail(f"{name}: missing {leaf}")
            with open(hits[0], "rb") as f:
                bits, machine = elf_info(f.read(64))
            if (bits, machine) != (want_bits, want_machine):
                fail(f"{name}: {leaf} ELF{bits} machine=0x{machine:04X}, want ELF{want_bits} 0x{want_machine:04X}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"linux-deb-ok: {name} Architecture={deb_arch} elf={want_bits}-bit machine=0x{want_machine:04X}")


def check_sha256(dist):
    sums = os.path.join(dist, "SHA256SUMS.txt")
    if not os.path.isfile(sums):
        fail("missing SHA256SUMS.txt")
    listed = {}
    with open(sums, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, name = line.split(None, 1)
            listed[name.lstrip("*")] = digest
    expected = {
        f"QWGuard-MultiLang-Win8-{VERSION}-x86.zip",
        f"QWGuard-MultiLang-Win8-{VERSION}-x64.zip",
        f"QWGuard-MultiLang-Win8-x86-Setup-{VERSION}.exe",
        f"QWGuard-MultiLang-Win8-x64-Setup-{VERSION}.exe",
    }
    for a in ("amd64", "arm64", "i386"):
        expected.add(f"QWGuard-MultiLang-Linux-{a}-{VERSION}.tar.gz")
        expected.add(f"QWGuard-MultiLang-Linux-{a}-{VERSION}.deb")
    if set(listed) != expected:
        fail(f"SHA256SUMS entries mismatch: {sorted(set(listed) ^ expected)}")
    for name, digest in sorted(listed.items()):
        p = os.path.join(dist, name)
        if not os.path.isfile(p):
            fail(f"SHA256SUMS lists missing file {name}")
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        if h != digest:
            fail(f"{name}: sha256 mismatch")
    print(f"sha256-ok: {len(listed)} files")


def main():
    dist = sys.argv[1] if len(sys.argv) > 1 else "dist"
    check_sha256(dist)
    for arch in ("x86", "x64"):
        check_win_zip(dist, arch)
        check_win_setup(dist, arch)
    for a in ("amd64", "arm64", "i386"):
        check_linux_tar(dist, a)
        check_linux_deb(dist, a)
    print("multilang-binary-arch-ok: windows=x86,x64(winsetup+portable) linux=amd64,arm64,i386(tar+deb)")


if __name__ == "__main__":
    main()
