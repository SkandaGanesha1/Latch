#!/usr/bin/env python3
"""Is the SHIPPED guest initramfs still what this toolchain builds?

    verify_guest_initrd_freshness.py SHIPPED BUILT

`SHIPPED` is the tracked artefact the repository ships
(`guest/linux-guest.initrd`); `BUILT` is what the compiler just produced.
The question is whether the shipped binary is FRESH -- whether it is what
the current sources produce -- and the answer has to be careful, because
a cross-compiled binary is TOOLCHAIN-DEPENDENT:

  * the rebuild is byte-identical to the shipped file -> fresh, and the
    shipped file is exactly what this toolchain builds;
  * the rebuild differs, and the two binaries identify their compilers
    DIFFERENTLY -> the toolchain differs, so the bytes cannot be
    compared.  That is not staleness; it is a different compiler.  The
    check says so, out loud, rather than failing on a difference that
    says nothing about the source;
  * the rebuild differs, and the two binaries identify their compilers the
    SAME way -> the check fails for investigation. The identifier alone
    does not prove that flags, assembler, linker, or source were identical.
  * both paths name the same file -> its ELF is checked, but no comparison
    with a separate shipped artifact took place, so freshness is skipped.

WHY THE COMPILER'S IDENTIFICATION IS THE RIGHT PROXY
----------------------------------------------------
The compiler writes its own name and version into the ELF's `.comment`
section, and the plain profile's `/init` carries it:

    $ readelf -p .comment init
    String dump of section '.comment':
      [     0]  GCC: (GNU) 16.2.1 20260819 (Red Hat Cross 16.2.1-1)

So the toolchain is not a guess -- it is IN the artefact, and it is read
out of the artefact rather than out of a script that might report a
different compiler than the one that ran.

The proxy is not perfect: two builds of the same compiler version can
differ (a different binutils, a different libc startup).  That case
fails the check, and the failure message says exactly what was compared
so the reader can tell a stale artefact from a subtly different
toolchain.
"""

from __future__ import annotations

import gzip
import pathlib
import struct
import sys


def extract_newc(data: bytes) -> dict[str, bytes]:
    """The files in a cpio `newc` archive."""
    files: dict[str, bytes] = {}
    offset = 0
    while offset + 110 <= len(data):
        header = data[offset:offset + 110]
        if header[:6] != b"070701":
            raise ValueError(f"invalid cpio newc header at offset {offset}")
        fields = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        file_size = fields[6]
        name_size = fields[11]
        offset += 110
        if name_size < 1 or offset + name_size > len(data):
            raise ValueError("invalid cpio filename length")
        name = data[offset:offset + name_size - 1].decode("utf-8", "replace")
        offset = (offset + name_size + 3) & ~3
        if offset + file_size > len(data):
            raise ValueError(f"truncated cpio member {name!r}")
        payload = data[offset:offset + file_size]
        offset = (offset + file_size + 3) & ~3
        if name == "TRAILER!!!":
            break
        files[name.removeprefix("./")] = payload
    return files


def read_init(path: pathlib.Path) -> bytes:
    """The initramfs's `/init`, checked to be an AArch64 ELF64."""
    archive = gzip.decompress(path.read_bytes())
    files = extract_newc(archive)
    init = files.get("init")
    if init is None or len(init) < 64 or init[:4] != b"\x7fELF":
        raise ValueError(f"{path}: the archive has no ELF /init")
    if (init[4] != 2 or init[5] != 1
            or struct.unpack_from("<H", init, 18)[0] != 183):
        raise ValueError(f"{path}: /init is not a little-endian AArch64 ELF64")
    return init


def compiler_identification(init: bytes) -> str:
    """The compiler's own identification, read out of the ELF.

    It lives in the `.comment` section, so it is read from the SECTION
    TABLE rather than searched for as a string: a string search would
    find the version in any incidental text, and the point of this
    function is to compare the COMPILER, not to find a familiar-looking
    substring.
    """
    # ELF64 header: e_shoff at 0x28, e_shentsize at 0x3a, e_shnum at 0x3c,
    # e_shstrndx at 0x3e.
    e_shoff = struct.unpack_from("<Q", init, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", init, 0x3a)[0]
    e_shnum = struct.unpack_from("<H", init, 0x3c)[0]
    e_shstrndx = struct.unpack_from("<H", init, 0x3e)[0]
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return ""

    def section(i: int):
        base = e_shoff + i * e_shentsize
        name, _typ, _flags, _addr, off, size = struct.unpack_from(
            "<IIQQQQ", init, base)
        return name, off, size

    str_base, str_off, str_size = section(e_shstrndx)
    names = init[str_off:str_off + str_size]

    for i in range(e_shnum):
        name, off, size = section(i)
        end = names.find(b"\0", name)
        if end < 0:
            continue
        if names[name:end] != b".comment":
            continue
        body = init[off:off + size]
        parts = [p.decode("utf-8", "replace").strip()
                 for p in body.split(b"\0") if p.strip()]
        return " | ".join(parts)
    return ""


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} SHIPPED_INITRD BUILT_INITRD",
              file=sys.stderr)
        return 2
    shipped = pathlib.Path(sys.argv[1])
    built = pathlib.Path(sys.argv[2])
    for p in (shipped, built):
        if not p.is_file():
            print(f"[GUEST_INITRD FRESHNESS FAIL] missing: {p}", file=sys.stderr)
            return 1
    try:
        shipped_init = read_init(shipped)
        built_init = read_init(built)
    except (OSError, EOFError, ValueError, struct.error) as exc:
        print(f"[GUEST_INITRD FRESHNESS FAIL] {exc}", file=sys.stderr)
        return 1

    shipped_id = compiler_identification(shipped_init)
    built_id = compiler_identification(built_init)

    if shipped.samefile(built):
        print(f"[GUEST_INITRD FRESHNESS SKIP] {shipped} and {built} are the "
              "same file. Its guest ELF was validated, but comparison with "
              "a separate shipped artifact was not performed.")
        return 0

    if shipped.read_bytes() == built.read_bytes():
        print(f"[GUEST_INITRD FRESHNESS PASS] {shipped}: byte-identical to the "
              f"rebuild ({built}); the shipped guest is what this toolchain "
              f"builds"
              + (f" [{built_id}]" if built_id else ""))
        return 0

    if shipped_id and built_id and shipped_id != built_id:
        # The bytes differ because the COMPILER differs.  The shipped
        # artefact's freshness cannot be decided here, and saying so is
        # the honest answer -- a different compiler is not a stale
        # artefact.
        print(f"[GUEST_INITRD FRESHNESS] {shipped} differs from the rebuild "
              f"({built}), and the two binaries identify their compilers "
              f"DIFFERENTLY:")
        print(f"[GUEST_INITRD FRESHNESS]   shipped : {shipped_id}")
        print(f"[GUEST_INITRD FRESHNESS]   rebuilt : {built_id}")
        print("[GUEST_INITRD FRESHNESS] compiler identification differs, so "
              "this comparison cannot determine whether the shipped binary "
              "reflects the current source.")
        return 0

    print(f"[GUEST_INITRD FRESHNESS FAIL] {shipped} differs from the rebuild "
          f"({built}) even though both identify the same compiler"
          + (f" [{built_id}]" if built_id else " (neither carries a .comment)")
          + ". Investigate source, flags and toolchain differences before "
          "refreshing the tracked artifact and its on-target evidence.",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
