# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Handles, tokens, drivers and system information."""

import struct
from dataclasses import replace
from typing import Optional, Tuple

from .base import (
    ACCESS_DENIED, ACCESS_VIOLATION, ASSUMED, IMAGE, INFO_LENGTH_MISMATCH, NOT_IMPLEMENTED, SELF_PROCESS, SELF_THREAD, SUCCESS,
    STATEFUL, SYNTHETIC_HANDLE, UNMODELLED, Answer, Call, acknowledge, bad_handle, expanded, granted, mapped, object_missing,
    open_object,
)  # fmt: skip

DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS = 1, 2
DATATYPE_MISALIGNMENT, BUFFER_OVERFLOW = 0x80000002, 0x80000005


def _refused(c: Call) -> Optional[Answer]:
    """The answer when an address the caller gave is no good, None when both are fine."""
    kind, buffer, length, p_length = c.args[:4]
    if kind == 5 and length and buffer & 3:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, "", f"class={kind} buffer={buffer:#x} is not aligned")
    if (length and not mapped(c, buffer, length)) or (p_length and not mapped(c, p_length, 4)):
        return Answer(ACCESS_VIOLATION, IMAGE, "", f"class={kind} buffer={buffer:#x} length={length:#x}")
    return None


def query_system(c: Call) -> Answer:
    kind, buffer, length, p_length = c.args[:4]
    processes = c.engine.source.processes
    if kind == 5 and processes:  # process list, straight from the image
        refused = _refused(c)
        if refused:
            return refused
        names = [process.name.encode("utf-16-le") for process in processes]
        sizes = [(0x100 + len(name) + 2 + 7) & ~7 for name in names]
        c.put32(p_length, sum(sizes))
        if length < sum(sizes):
            return Answer(INFO_LENGTH_MISMATCH, IMAGE, "process list", f"length={length:#x}")
        blob = b""
        for index, (process, name, size) in enumerate(zip(processes, names, sizes)):
            entry = bytearray(size)
            last = index == len(processes) - 1
            struct.pack_into("<I", entry, 0, 0 if last else size)
            struct.pack_into("<HHIQ", entry, 0x38, len(name), len(name) + 2, 0, buffer + len(blob) + 0x100)
            struct.pack_into("<QQ", entry, 0x50, process.pid, process.ppid)
            entry[0x100 : 0x100 + len(name)] = name
            blob += entry
        c.write(buffer, blob)
        return Answer(SUCCESS, IMAGE, "process list", f"{len(processes)} processes")
    if kind == 35 and length >= 2:
        refused = _refused(c)
        if refused:
            return refused
        c.write(buffer, b"\x01\x01" if c.choice else b"\x00\x01")
        return c.assume(SUCCESS, target="kernel debugger")
    return Answer(NOT_IMPLEMENTED, UNMODELLED, "", f"class={kind}")


def close(c: Call) -> Answer:
    handle = c.number(c.args[0])
    name = c.handle(handle)
    c.forget(handle)
    c.world.received.pop(handle, None)
    return Answer(SUCCESS, IMAGE, name)


def duplicate(c: Call) -> Answer:
    process, handle, target, p_target, access, _, options = c.args[:7]
    handle = c.number(handle)
    name = c.handle(handle) if c.is_self(process) else f"<handle {handle:#x}>"  # else it is a number of the other process
    known = c.known(handle)
    if not c.is_self(process) or not c.is_self(target):
        if known and known.kind in (*STATEFUL, "process") and options & DUPLICATE_CLOSE_SOURCE and c.is_self(process):
            c.forget(handle)
        return c.assume(SUCCESS, target=name, detail=f"{c.handle(process)} -> {c.handle(target)}")
    if handle == SELF_PROCESS:
        c.new_handle(p_target, "process", f"pid {c.engine.source.pid}")
    elif handle == SELF_THREAD:
        c.new_handle(p_target, "thread", name)
    elif known:
        value = c.new_handle(p_target, known.kind, known.name)
        access = known.access if options & DUPLICATE_SAME_ACCESS else granted(known.kind, access)
        c.world.handles[value] = replace(known, access=access)
        if known.kind in STATEFUL:
            c.world.signals[value] = c.signal(handle, known.kind)
        if handle in c.world.tags:
            c.world.tags[value] = c.world.tags[handle]
    else:
        c.put64(p_target, handle)  # a handle from the image: nothing is known about it
    if known and options & DUPLICATE_CLOSE_SOURCE:
        c.forget(handle)
    return Answer(SUCCESS, IMAGE, name)


def named(c: Call, handle: int) -> Tuple[str, Optional[str], str]:
    """Kind and full name of an object, "" if it has none and None if it is not known, and the basis of that."""
    made = c.world.handles.get(handle)
    if made is None:
        opened = c.engine.source.opened(handle) if handle < SYNTHETIC_HANDLE else None
        return (opened.kind, opened.name, IMAGE) if opened else ("", None, UNMODELLED)
    name, folder = made.name, c.engine.source.opened(made.folder) if made.folder else None
    if made.kind in ("process", "thread", "token"):
        name = ""  # those of the trace are only for people
    elif name:
        # That of a section can be the one of its file, a socket has that of its peer, and a drive is a link to a device
        name = expanded(name, folder) if made.kind in ("key", "file", *STATEFUL) else ""
        name = name if name[:1] == "\\" and not name.startswith("\\??\\") else None
    return made.kind, name, ASSUMED


# source: ntoskrnl.exe 26100 (ObQueryNameStringMode, IopQueryNameInternal, CmpDoQueryKeyName) for names and small buffers
def query_object(c: Call) -> Answer:
    """The name of an object.  Before a 32-bit program opens a key or a mutant, WoW64 asks for that of the folder it is in."""
    handle, kind, buffer, length, p_length = c.args[:5]
    target, detail = c.handle(handle), f"class={kind}" if kind != 1 else f"name information, length={length:#x}"
    if kind != 1:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    if length and buffer & 3:
        return Answer(DATATYPE_MISALIGNMENT, IMAGE, target, detail)
    if length and not mapped(c, buffer, length) or p_length and not mapped(c, p_length, 4):
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    itself = handle in (SELF_PROCESS, SELF_THREAD)
    refused = None if itself else bad_handle(c, handle, 0)
    if refused:
        return refused
    kind, name, basis = ("", "", IMAGE) if itself else named(c, handle & ~3)
    if name is None or len(name) >= 0x7FFF:  # more does not fit into a UNICODE_STRING
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    data, status = name.encode("utf-16-le"), SUCCESS
    size = 16 + len(data) + 2 if data else 16
    if length < size:  # Windows can have put some of the name into the buffer then, which is left out
        status = BUFFER_OVERFLOW if kind == "file" and length >= 16 else INFO_LENGTH_MISMATCH
    elif data:
        room = len(data) if kind == "key" else len(data) + 2
        c.write(buffer, struct.pack("<HHIQ", len(data), room, 0, buffer + 16) + data + b"\0\0")
    else:
        c.write(buffer, bytes(16))
    c.put32(p_length, size)
    return Answer(status, basis, target, f"{detail}: {name or 'none'}")


def open_token(c: Call) -> Answer:
    position = 3 if c.name.endswith("Ex") else 2
    if "Thread" in c.name:
        return c.assume(0xC000007C, target="current thread")
    c.new_handle(c.args[position], "token", "token")
    return c.assume(SUCCESS, target=c.handle(c.args[0]), detail=f"access={c.args[1]:#x}")


def load_driver(c: Call) -> Answer:
    return c.assume(ACCESS_DENIED, target=c.unicode(c.args[0]))


HANDLERS = {
    "NtClose": close, "NtDuplicateObject": duplicate, "NtOpenSection": open_object,
    "NtOpenProcessToken": open_token, "NtOpenProcessTokenEx": open_token,
    "NtOpenThreadToken": open_token, "NtOpenThreadTokenEx": open_token,
    "NtAdjustPrivilegesToken": acknowledge, "NtLoadDriver": load_driver,
    "NtQuerySystemInformation": query_system, "NtFlushInstructionCache": acknowledge, "NtQueryObject": query_object,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtQuerySystemInformation": (0, 2), "NtDuplicateObject": (4, 5, 6),
    "NtOpenProcessToken": (1,), "NtOpenProcessTokenEx": (1, 2), "NtQueryObject": (1, 3),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    if c.name == "NtQuerySystemInformation" and c.args[0] == 35 and not _refused(c):
        return ("debugger present",)
    return object_missing(c) if c.name == "NtOpenSection" else ()
