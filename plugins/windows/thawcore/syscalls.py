# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""System call numbers, taken from the ntdll and win32u copies in the image itself."""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from . import pe
from .source import Source

STUB_MODULES = ("ntdll.dll", "win32u.dll")
STUB_LENGTH = 32


@dataclass
class SyscallTable:
    names: Dict[int, str] = field(default_factory=dict)  # number -> name
    stubs: Dict[int, Tuple[str, int]] = field(default_factory=dict)  # start -> name, number
    inferred: Dict[str, int] = field(default_factory=dict)  # stubs that were unreadable or patched
    notes: List[str] = field(default_factory=list)


def _add_32bit(source: Source, module, table: SyscallTable) -> None:
    """Names from the 32-bit copy (mov eax, imm32).  The numbers are those of the 64-bit system;
    window calls of 32-bit programs come from wow64win, which has no names of its own."""
    for name, address in pe.exports(source.read, module.base).items():
        code = source.read(address, 5) if name.startswith("Nt") else None
        if code and code[0] == 0xB8:
            table.names.setdefault(struct.unpack_from("<H", code, 1)[0], name)


def _number(code) -> int:
    """Number loaded by an intact stub (mov r10, rcx; mov eax, imm32), else -1."""
    if code and code[:4] == b"\x4c\x8b\xd1\xb8":
        return struct.unpack_from("<I", code, 4)[0]
    return -1


def build(source: Source) -> SyscallTable:
    table, low = SyscallTable(), []
    for module in source.modules:
        if module.name not in STUB_MODULES:
            continue
        if source.wow64 and pe.is_32bit(source.read, module.base):
            low.append(module)
            continue
        exports = pe.exports(source.read, module.base)
        prefix = "Zw" if module.name == "ntdll.dll" else "Nt"
        stubs = sorted((a, n) for n, a in exports.items() if n.startswith(prefix))
        if not stubs:
            table.notes.append(f"{module.name}: export table unavailable")
            continue
        parsed = {a: _number(source.read(a, 8)) for a, _ in stubs}
        known = [(i, parsed[a]) for i, (a, _) in enumerate(stubs) if parsed[a] >= 0]
        # In ntdll the stubs lie in number order.  Use that for stubs that are paged
        # out or overwritten by a hook, but only if every intact stub agrees.
        ordered = module.name == "ntdll.dll" and bool(known) and all(i == n for i, n in known)
        for index, (address, name) in enumerate(stubs):
            number = parsed[address]
            name = "Nt" + name[2:]
            if number < 0:
                if not ordered:
                    continue
                number = index
                table.inferred[name] = number
            table.names.setdefault(number, name)
            table.stubs[address] = (name, number)
        if module.name == "ntdll.dll" and not table.names:
            table.notes.append("ntdll.dll: no intact system call stub found")
    for module in low:
        _add_32bit(source, module, table)
    return table
