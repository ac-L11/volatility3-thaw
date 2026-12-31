# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Library functions that are answered as a whole.

Who has a host name is not in the image, and the way to a server leads through other processes.  So nobody has the name,
unless exploration makes an address up.

OutputDebugString raises an exception to tell a debugger, and handles it itself if there is none.  In 32-bit programs the
engine cannot follow that, and there is nothing to see unless the program has a handler of its own.  So it just returns.

GetClipboardData shows the text to another library before it returns it.  That one would have to be loaded, and if it is
not in the image, the program would not get anything.  SetClipboardData is only answered if its code is not in the image.
GetUserName asks another process, too: the one that everybody logs on with.  Its own code runs.  Only if that cannot be
followed to its end, the name comes from the environment of the program.

What they promise is from the public documentation of Microsoft: getaddrinfo, addrinfo, freeaddrinfo, gethostbyname,
hostent, DnsQuery_A, DNS_RECORD, DnsRecordListFree, OutputDebugStringA, GetClipboardData, SetClipboardData,
GlobalSize and the lists of error codes of Winsock and Windows.
"""

import ipaddress
import struct
from typing import Dict, Optional, Tuple

from . import pe
from .nt import gui
from .nt.base import ASSUMED, FORCED, Answer, Call
from .nt.memory import reserve
from .source import PAGE, Source

FOUND = "the host has an address"
HOST_NOT_FOUND, NAME_ERROR = 11001, 9003  # WSAHOST_NOT_FOUND, DNS_ERROR_RCODE_NAME_ERROR
AF_UNSPEC, AF_INET, AF_INET6 = 0, 2, 23
AI_CANONNAME, AI_NUMERICHOST = 2, 4
DNS_TYPE_A = 1
PAGE_READWRITE = 4
MAX_NAME = 256
VECTORED = {8: ("gs_base", 0x60, 0x50), 4: ("fs_base", 0x30, 0x28)}  # TEB.ProcessEnvironmentBlock, PEB.CrossProcessFlags
USING_VEH = 4  # in these flags
LAST_ERROR = {8: ("gs_base", 0x68), 4: ("fs_base", 0x34)}  # TEB.LastErrorValue
INFO, ENTRY, QUERY, FREE, DEBUG = "addrinfo", "hostent", "DNS_RECORD", "free", "debug"  # what the functions give or take
PASTE, COPY, SIZE = "clipboard", "text for the clipboard", "size of what is in the clipboard"
REWOUND = (INFO, ENTRY, QUERY, FREE, DEBUG)  # a thread that waits in one of these can go back to its start: see ``retrace``
USER = "user"
# PEB.ProcessParameters, and where in them Environment is.  From the kernel symbols, the same in builds 9600 to 26100
ENVIRONMENT = {8: (0x20, 0x80), 4: (0x10, 0x48)}
MAX_ENVIRONMENT, LONGEST_USER = 1 << 16, 256  # characters; the second one is UNLEN
INSUFFICIENT_BUFFER = 122
# Number of arguments.  Functions that end in W take UTF-16
FUNCTIONS = {
    "ws2_32.dll!getaddrinfo": (INFO, 4), "ws2_32.dll!GetAddrInfoW": (INFO, 4), "ws2_32.dll!gethostbyname": (ENTRY, 1),
    "ws2_32.dll!FreeAddrInfoW": (FREE, 1), "ws2_32.dll!freeaddrinfo": (FREE, 1),  # one function; the last name is shown
    "dnsapi.dll!DnsQuery_A": (QUERY, 6), "dnsapi.dll!DnsQuery_UTF8": (QUERY, 6), "dnsapi.dll!DnsQuery_W": (QUERY, 6),
    "dnsapi.dll!DnsFree": (FREE, 2), "dnsapi.dll!DnsRecordListFree": (FREE, 2),
    "kernel32.dll!OutputDebugStringA": (DEBUG, 1), "kernel32.dll!OutputDebugStringW": (DEBUG, 1),  # only jumps to the next
    "kernelbase.dll!OutputDebugStringA": (DEBUG, 1), "kernelbase.dll!OutputDebugStringW": (DEBUG, 1),
    "user32.dll!GetClipboardData": (PASTE, 1), "user32.dll!SetClipboardData": (COPY, 2),
    "kernel32.dll!GlobalSize": (SIZE, 1), "kernelbase.dll!GlobalSize": (SIZE, 1),
    "advapi32.dll!GetUserNameA": (USER, 2), "advapi32.dll!GetUserNameW": (USER, 2),
}  # fmt: skip


def functions(source: Source) -> Dict[int, str]:
    """Address -> name of the functions that are answered here."""
    found = {}
    for module in source.modules:
        names = [name for name in FUNCTIONS if name.startswith(module.name + "!")]
        exports = pe.exports(source.read, module.base) if names else {}
        found.update({exports[name.partition("!")[2]]: name for name in names if name.partition("!")[2] in exports})
    return found


def _width(c: Call) -> int:
    return 4 if c.engine.is_low() else 8


def _pointers(c: Call, *values: int) -> bytes:
    return b"".join(value.to_bytes(_width(c), "little") for value in values)


def _encoded(c: Call, text: str) -> bytes:
    return (text + "\0").encode("utf-16-le" if c.name.endswith("W") else "latin-1")


def _text(c: Call, address: int) -> str:
    """A string argument, "" if it is none or not one that a host can be called."""
    end, text = _encoded(c, ""), b""
    while len(text) < MAX_NAME * len(end):
        letter = c.read(address + len(text), len(end))
        if not letter or letter == end:
            name = text.decode("utf-16-le" if len(end) == 2 else "latin-1", "replace")
            return name if letter and name.isascii() and name.isprintable() else ""
        text += letter
    return ""


def host(c: Call) -> str:
    """The name, if only a server can know it.

    A number is converted without asking anyone, and a name without a dot may be the one of this computer.
    """
    name = _text(c, c.args[0]) if FUNCTIONS[c.name][0] in (INFO, ENTRY, QUERY) else ""
    _, dot, last = name.rstrip(".").rpartition(".")
    return name if dot and ":" not in name and not last[:1].isdigit() else ""


def _hints(c: Call) -> Tuple[int, ...]:
    """Flags, family, type and protocol that the caller of getaddrinfo wants, () if they cannot be read."""
    data = c.read(c.args[2], 16) if c.args[2] else bytes(16)
    return struct.unpack("<4I", data) if data else ()


def _port(c: Call) -> Optional[int]:
    text = _text(c, c.args[1]) if c.args[1] else "0"
    return int(text) if text.isdigit() and int(text) < 1 << 16 else None  # the names of services are in a file


def _pointer(c: Call, address: int) -> int:
    return int.from_bytes(c.read(address, _width(c)) or b"", "little")


def _has_handlers(c: Call) -> bool:
    """Whether the program has vectored exception handlers, which see every exception first."""
    register, peb, flags = VECTORED[_width(c)]
    return bool(c.u32(_pointer(c, c.engine.reg(register) + peb) + flags) & USING_VEH)


def _variable(c: Call, name: str) -> str:
    """An environment variable of the program as it is now, "" if there is none or if it cannot be read."""
    register, peb, _ = VECTORED[_width(c)]
    parameters, environment = ENVIRONMENT[_width(c)]
    address, text = _pointer(c, _pointer(c, _pointer(c, c.engine.reg(register) + peb) + parameters) + environment), ""
    while address and "\0\0" not in text and len(text) < MAX_ENVIRONMENT:
        part = c.read(address, PAGE - address % PAGE)
        if not part:
            break
        text, address = text + part.decode("utf-16-le", "replace"), address + len(part)
    entries, end, _ = text.partition("\0\0")
    for entry in entries.split("\0")[: None if end else -1]:  # without the end, the last one can be cut off
        key, _, value = entry.partition("=")
        if key.upper() == name:
            return value
    return ""


# source: advapi32.dll and sspicli.dll 26100 (GetUserNameExW and GetUserNameExA with 0x10002: sizes and errors)
def _user(c: Call) -> Answer:
    """The name of the user.  Whose name a program shows that acts for another user is not looked at."""
    name, room, low = _variable(c, "USERNAME"), min(c.u32(c.args[1]), 0x7FFF), c.name.endswith("A")
    # For services of the system it is the name of the computer and "$", but some of them are called SYSTEM
    if not name or name.endswith("$") or len(name) > LONGEST_USER or low and not name.isascii() or not c.args[1]:
        return Answer(0, ASSUMED, detail="the user name is not known")
    text = _encoded(c, name)
    size = len(text) // (1 if low else 2)
    if room < size or not c.args[0]:
        register, offset = LAST_ERROR[_width(c)]
        c.put32(c.engine.reg(register) + offset, INSUFFICIENT_BUFFER)
        c.put32(c.args[1], size * (2 if low else 1))  # what the real function does, not what its documentation says
        return Answer(0, ASSUMED, detail=f"user {name}, from the variable USERNAME, needs a larger buffer")
    c.write(c.args[0], text)
    c.put32(c.args[1], size)
    return Answer(1, ASSUMED, detail=f"user {name}, from the variable USERNAME")


def applies(c: Call) -> bool:
    """Whether the call is answered as a whole.  Everything else is left to the real code."""
    kind = FUNCTIONS[c.name][0]
    if kind == DEBUG:
        if _width(c) == 4 or not _has_handlers(c):
            return True
        # The real code calls them.  But if a library sends the message, not the function that turns W into A, and the
        # real code cannot be followed, all of the library function would be cut short
        frames, ret = c.engine.frames, c.u64(c.engine.reg("rsp"))
        return bool(frames and frames[-1].entry not in c.engine.process.lookups and c.engine.source.module_at(ret))
    if kind == USER:
        return False  # only if its code cannot be followed
    if kind == FREE:
        return c.args[0] in c.world.allocations  # not from the heap, but from ``answer``
    if kind in (PASTE, COPY, SIZE):
        return kind == PASTE or kind == SIZE and c.args[0] in c.world.clipboard.memory
    if kind == INFO:
        flags, family = (_hints(c) or (AI_NUMERICHOST, 0))[:2]
        if flags & AI_NUMERICHOST or family not in (AF_UNSPEC, AF_INET, AF_INET6) or not c.read(c.args[3], _width(c)):
            return False
    return bool(host(c))


def _fits(c: Call) -> bool:
    """Whether the caller can take an IPv4 address, and all that goes with it is known."""
    kind = FUNCTIONS[c.name][0]
    if kind == QUERY:
        return c.args[1] & 0xFFFF == DNS_TYPE_A and c.args[4] != 0
    hints = _hints(c) if kind == INFO else (0, AF_INET)
    return bool(hints) and hints[1] in (AF_UNSPEC, AF_INET) and (kind != INFO or _port(c) is not None)


def alternatives(c: Call) -> Tuple[str, ...]:
    """What if somebody had the name, or had copied something?"""
    if FUNCTIONS[c.name][0] == PASTE:
        return gui.nothing_copied(c, c.args[0] & 0xFFFFFFFF)
    name = host(c)
    return (FOUND,) if name and _key(name) not in c.world.hosts and _fits(c) else ()


def _key(name: str) -> str:
    return name.lower().rstrip(".")


def answer(c: Call) -> Answer:
    """What the function returns.  ``detail`` says how that came about."""
    kind = FUNCTIONS[c.name][0]
    if kind == FREE:
        return Answer(0, ASSUMED, detail="the memory was made up")
    if kind == DEBUG:
        return Answer(0, ASSUMED, detail="no debugger" + (", but the program has exception handlers" if _has_handlers(c) else ""))
    if kind == PASTE:
        return _paste(c, c.args[0] & 0xFFFFFFFF)
    if kind == COPY:
        return _copy(c, c.args[0] & 0xFFFFFFFF, c.args[1])
    if kind == SIZE:
        data = c.world.clipboard.memory.get(c.args[0], b"")
        return Answer(len(data), ASSUMED, detail="memory of the clipboard" if data else "size not known")
    if kind == USER:
        return _user(c)
    name = _text(c, c.args[0])
    if c.choice:  # an address that is reserved for documentation (RFC 5737), so that nobody takes it for the real one
        c.world.hosts.setdefault(_key(name), f"192.0.2.{len(c.world.hosts) % 254 + 1}")
    made_up = c.world.hosts.get(_key(name), "")
    try:
        address = ipaddress.IPv4Address(made_up or name).packed if _fits(c) else b""
    except ValueError:
        address = b""
    base = reserve(c.world, PAGE, PAGE_READWRITE) if address else 0
    if kind != ENTRY:
        c.write(c.args[3 if kind == INFO else 4], _pointers(c, base))
    if address:
        c.write(base, {INFO: _addrinfo, ENTRY: _hostent, QUERY: _record}[kind](c, base, name, address))
        remark = f"made-up address {made_up}" if made_up else "address taken from the argument"
        return Answer(base if kind == ENTRY else 0, FORCED if made_up else ASSUMED, host(c), remark, action="found")
    if kind != QUERY:
        register, offset = LAST_ERROR[_width(c)]
        c.put32(c.engine.reg(register) + offset, HOST_NOT_FOUND)
    return Answer({INFO: HOST_NOT_FOUND, ENTRY: 0, QUERY: NAME_ERROR}[kind], ASSUMED, host(c), "host not found")


# source: user32.dll 19041 and 26100 (GetClipboardData), kernelbase.dll 26100 (GlobalLock)
def _paste(c: Call, kind: int) -> Answer:
    """A copy of what is in the clipboard.  Its address is also its handle, as for all memory that is GMEM_FIXED."""
    clipboard, handle = c.world.clipboard, gui.copied(c, kind)
    data, address = clipboard.memory.get(handle), clipboard.copies.get(handle, handle)
    if data is not None and address == handle:
        address = clipboard.copies[handle] = reserve(c.world, len(data), PAGE_READWRITE)
        clipboard.memory[address] = data
        c.write(address, data)
    return c.assume(address, target=gui.format_name(kind), detail=gui.content(c, kind))


# source: kernelbase.dll 26100 (GlobalLock): the handle of memory that can move is where its address is
def _copy(c: Call, kind: int, handle: int) -> Answer:
    """Put into the clipboard what the program has there, as far as that is known: a text."""
    address = int.from_bytes(c.read(handle, _width(c)) or b"", "little") if handle & _width(c) else handle
    gui.put_text(c, kind, handle, c.read(address, PAGE) or c.read(address, PAGE - address % PAGE) or b"")
    return c.assume(handle, target=gui.format_name(kind), detail=gui.content(c, kind))


def _join(*parts: Tuple[int, bytes]) -> bytes:
    """Bytes with each part at its offset."""
    data = bytearray(PAGE)
    for offset, part in parts:
        data[offset : offset + len(part)] = part
    return bytes(data)


def _addrinfo(c: Call, base: int, name: str, address: bytes) -> bytes:
    flags, _, kind, protocol = _hints(c)
    title = base + 0x80 if flags & AI_CANONNAME else 0
    socket = struct.pack("<H", AF_INET) + struct.pack(">H", _port(c)) + address
    head = struct.pack("<4I", 0, AF_INET, kind, protocol) + _pointers(c, 16, title, base + 0x40, 0)
    return _join((0, head), (0x40, socket), (0x80, _encoded(c, name)))


def _hostent(c: Call, base: int, name: str, address: bytes) -> bytes:
    names = _pointers(c, base + 0x80, base + 0x20) + struct.pack("<HH", AF_INET, len(address))
    head = names.ljust(3 * _width(c), b"\0") + _pointers(c, base + 0x30)
    return _join((0, head), (0x30, _pointers(c, base + 0x40, 0)), (0x40, address), (0x80, _encoded(c, name)))


def _record(c: Call, base: int, name: str, address: bytes) -> bytes:
    fields = struct.pack("<HHIII", DNS_TYPE_A, len(address), 1, 300, 0) + address  # flag: from the answer section
    return _join((0, _pointers(c, 0, base + 0x80) + fields), (0x80, _encoded(c, name)))
