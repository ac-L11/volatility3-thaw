# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Minimal parser for PE files that are already mapped in the process."""

import struct
import uuid
from typing import Callable, Dict, List, Optional, Tuple

Reader = Callable[[int, int], Optional[bytes]]
MAX_EXPORTS = 0x10000


def _u32(read: Reader, address: int) -> Optional[int]:
    data = read(address, 4)
    return struct.unpack("<I", data)[0] if data else None


def data_directory(read: Reader, base: int, index: int) -> Tuple[int, int]:
    """(rva, size) of a data directory, (0, 0) if unavailable."""
    if read(base, 2) != b"MZ":
        return 0, 0
    e_lfanew = _u32(read, base + 0x3C)
    if not e_lfanew or e_lfanew > 0x1000 or read(base + e_lfanew, 4) != b"PE\0\0":
        return 0, 0
    optional = base + e_lfanew + 24
    tables = {b"\x0b\x02": 112, b"\x0b\x01": 96}.get(read(optional, 2) or b"")  # PE32+, PE32
    if tables is None:
        return 0, 0
    entry = read(optional + tables + 8 * index, 8)
    return struct.unpack("<II", entry) if entry else (0, 0)


def is_32bit(read: Reader, base: int) -> bool:
    e_lfanew = _u32(read, base + 0x3C) if read(base, 2) == b"MZ" else None
    return bool(e_lfanew and e_lfanew <= 0x1000 and read(base + e_lfanew + 24, 2) == b"\x0b\x01")


def entry_point(read: Reader, base: int) -> int:
    """Absolute entry point of a mapped PE32+ image, 0 if there is none."""
    e_lfanew = _u32(read, base + 0x3C)
    if read(base, 2) != b"MZ" or not e_lfanew or e_lfanew > 0x1000:
        return 0
    if read(base + e_lfanew, 4) != b"PE\0\0":
        return 0
    rva = _u32(read, base + e_lfanew + 24 + 16)
    return base + rva if rva else 0


def image_size(read: Reader, base: int) -> int:
    e_lfanew = _u32(read, base + 0x3C) or 0
    if read(base, 2) != b"MZ" or e_lfanew > 0x1000:
        return 0
    return _u32(read, base + e_lfanew + 24 + 56) or 0


def read_only_ranges(read: Reader, base: int) -> List[Tuple[int, int]]:
    """Address ranges of sections without write access."""
    e_lfanew = _u32(read, base + 0x3C) or 0
    header = read(base + e_lfanew, 24) if read(base, 2) == b"MZ" and e_lfanew < 0x1000 else None
    if not header or header[:4] != b"PE\0\0":
        return []
    count, optional = struct.unpack_from("<H", header, 6)[0], struct.unpack_from("<H", header, 20)[0]
    ranges = []
    for index in range(min(count, 96)):
        section = read(base + e_lfanew + 24 + optional + 40 * index, 40)
        if section:
            size, rva = struct.unpack_from("<II", section, 8)
            if not struct.unpack_from("<I", section, 36)[0] & 0x80000000:
                ranges.append((base + rva, base + rva + size))
    return ranges


def exports(read: Reader, base: int) -> Dict[str, int]:
    """Exported name -> absolute address.  Forwarders are left out."""
    rva, size = data_directory(read, base, 0)
    header = read(base + rva, 40) if rva else None
    if not header:
        return {}
    functions, names = struct.unpack_from("<II", header, 20)
    f_rva, n_rva, o_rva = struct.unpack_from("<III", header, 28)
    if functions > MAX_EXPORTS or names > MAX_EXPORTS:
        return {}
    result = {}
    for index in range(names):
        # Read entry by entry: a paged-out page must not lose the whole table
        name_rva = _u32(read, base + n_rva + 4 * index)
        ordinal = read(base + o_rva + 2 * index, 2)
        if not name_rva or not ordinal:
            continue
        ordinal = struct.unpack("<H", ordinal)[0]
        target = _u32(read, base + f_rva + 4 * ordinal) if ordinal < functions else None
        if not target or rva <= target < rva + size:
            continue
        name = cstring(read, base + name_rva)
        if name:
            result[name] = base + target
    return result


def pdb_guid(read: Reader, base: int) -> Optional[Tuple[str, int, str]]:
    """GUID, age and name of the symbol file that belongs to an image."""
    rva, size = data_directory(read, base, 6)
    for offset in range(0, min(size, 28 * 16), 28):
        entry = read(base + rva + offset, 28)
        if entry and struct.unpack_from("<I", entry, 12)[0] == 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
            record = read(base + struct.unpack_from("<I", entry, 20)[0], 24)
            if record and record[:4] == b"RSDS":
                name = cstring(read, base + struct.unpack_from("<I", entry, 20)[0] + 24)
                return uuid.UUID(bytes_le=record[4:20]).hex.upper(), struct.unpack_from("<I", record, 20)[0], name
    return None


def export_name(read: Reader, base: int) -> str:
    """The name a DLL gives itself in its export table."""
    rva, _ = data_directory(read, base, 0)
    name = _u32(read, base + rva + 12) if rva else None
    return cstring(read, base + name) if name else ""


def cstring(read: Reader, address: int, limit: int = 256) -> str:
    out = b""
    while len(out) < limit:
        step = min(64, 0x1000 - (address & 0xFFF))
        data = read(address, step)
        if data is None:
            return ""
        end = data.find(b"\0")
        if end >= 0:
            return (out + data[:end]).decode("latin-1")
        out += data
        address += step
    return ""


def guard_pointers(read: Reader, base: int) -> Tuple[List[int], List[int]]:
    """Control Flow Guard helpers of a module: (check functions, dispatch functions).

    The load configuration directory holds the address of a pointer to each helper.
    """
    rva, _ = data_directory(read, base, 10)
    size = _u32(read, base + rva) if rva else 0
    found: Tuple[List[int], List[int]] = ([], [])
    # IMAGE_LOAD_CONFIG_DIRECTORY64: CFG check/dispatch, XFG check/dispatch/table dispatch
    wanted, width, fmt = ((0x70, 0), (0x78, 1), (0x118, 0), (0x120, 1), (0x128, 1)), 8, "<Q"
    if is_32bit(read, base):
        wanted, width, fmt = ((0x48, 0),), 4, "<I"
    for offset, kind in wanted:
        if not size or offset + width > size:
            continue
        slot = read(base + rva + offset, width)
        slot = struct.unpack(fmt, slot)[0] if slot else 0
        helper = read(slot, width) if slot else None
        helper = struct.unpack(fmt, helper)[0] if helper else 0
        if helper:
            found[kind].append(helper)
    return found
