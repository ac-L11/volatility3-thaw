# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Registry keys and values."""

import struct
from typing import Callable, Optional, Tuple

from .base import (
    ACCESS_DENIED, ACCESS_VIOLATION, ASSUMED, IMAGE, INFO_LENGTH_MISMATCH, INVALID_PARAMETER, MAX_DATA, NOT_FOUND,
    NOT_IMPLEMENTED, SELF_PROCESS, SUCCESS, SYNTHETIC_HANDLE, TYPE_MISMATCH, UNMODELLED, Answer, Call, acknowledge, bad_handle,
    create_object, mapped, no_more_entries, object_exists, open_object,
)  # fmt: skip
from .system import BUFFER_OVERFLOW, DATATYPE_MISALIGNMENT, named

INVALID_INFO_CLASS, BUFFER_TOO_SMALL = 0xC0000003, 0xC0000023
NAME, HANDLE_TAGS = 3, 7  # KEY_INFORMATION_CLASS
SET_HANDLE_TAGS = 5  # KEY_SET_INFORMATION_CLASS


def _refused(c: Call, handle: int, empty: bool = False) -> Optional[Answer]:
    """The answer if a handle is not to a key, None if it is or if nothing is known about it.  ``empty``: it may allow nothing."""
    if handle == SELF_PROCESS:
        return Answer(TYPE_MISMATCH, IMAGE, c.handle(handle))
    refused = bad_handle(c, handle, 0, "key")
    opened = c.known(handle & ~3) or (c.engine.source.opened(handle & ~3) if handle < SYNTHETIC_HANDLE else None)
    if refused or not opened or opened.kind == "key" and (opened.access or empty):
        return refused
    return Answer(ACCESS_DENIED if opened.kind == "key" else TYPE_MISMATCH, IMAGE, c.handle(handle))


# source: ntoskrnl.exe 26100 (NtQueryKey, CmQueryKey)
def query_key(c: Call) -> Answer:
    """Name of a key, and the number that programs keep with their handle to it.  kernelbase asks for both before it opens a key."""
    handle, kind, buffer, length, p_length = c.args[:5]
    target, detail = c.handle(handle), f"class={kind}"
    if kind > 8:
        return Answer(INVALID_PARAMETER, IMAGE, target, detail)
    if kind not in (NAME, HANDLE_TAGS):  # the others are about what is in the key
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    if length and buffer & 3:
        return Answer(DATATYPE_MISALIGNMENT, IMAGE, target, detail)
    if length and not mapped(c, buffer, length) or not mapped(c, p_length, 4):
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    refused = _refused(c, handle)
    if refused:
        return refused
    _, name, basis = named(c, handle & ~3)
    if kind == HANDLE_TAGS:
        tags, basis = _tags(c, handle & ~3)
        data = None if tags is None else struct.pack("<I", tags)
        detail = "tags of the handle" + ("" if tags is None else f": {tags:#x}")
    else:
        text = (name or "").encode("utf-16-le")
        data = struct.pack("<I", len(text)) + text if name else None
        detail = f"name of the key, length={length:#x}" + (f": {name}" if name else "")
    if data is None:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    c.put32(p_length, len(data))
    if length < 4:
        return Answer(BUFFER_TOO_SMALL, basis, target, detail)
    c.write(buffer, data[:length])
    return Answer(SUCCESS if length >= len(data) else BUFFER_OVERFLOW, basis, target, detail)


def _tags(c: Call, handle: int) -> Tuple[Optional[int], str]:
    """That number, None if it is not known, and how it is known."""
    if handle in c.world.tags:
        return c.world.tags[handle], ASSUMED
    opened = c.engine.source.opened(handle) if handle < SYNTHETIC_HANDLE else None
    return (opened.tags, IMAGE) if opened else (None, UNMODELLED)


# source: ntoskrnl.exe 26100 (CmpDoParseKey, CmpCreateKeyBody)
def _begun(c: Call, answer: Callable[[Call], Answer]) -> Answer:
    """Opens or makes a key.  The number that comes with its handle is that of the key that its name begins at."""
    start = c.u64(c.args[2] + 8) if c.args[2] else 0
    tags = _tags(c, start & ~3)[0] if start else 0
    reply = answer(c)
    if reply.status < 1 << 31:
        c.world.tags[c.u64(c.args[0])] = tags
    return reply


def open_key(c: Call) -> Answer:
    return _begun(c, open_object)


def create_key(c: Call) -> Answer:
    return _begun(c, create_object)


# source: ntoskrnl.exe 26100 (NtSetInformationKey)
def set_key_information(c: Call) -> Answer:
    handle, kind, buffer, length = c.args[:4]
    target, detail = c.handle(handle), f"class={kind}"
    if kind > SET_HANDLE_TAGS:
        return Answer(INVALID_INFO_CLASS, IMAGE, target, detail)
    if length != (4 if kind else 8):
        return Answer(INFO_LENGTH_MISMATCH, IMAGE, target, detail)
    if not mapped(c, buffer, length):
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    if kind != SET_HANDLE_TAGS:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    refused = _refused(c, handle, empty=True)
    if refused:
        return refused
    c.world.tags[handle & ~3] = c.u32(buffer) & 0xFFFF
    return c.assume(SUCCESS, target=target, detail=f"tags of the handle: {c.world.tags[handle & ~3]:#x}")


def query_value(c: Call) -> Answer:
    handle, p_name, kind, buffer, length, p_length = c.args[:6]
    target = f"{c.handle(handle)}\\{c.unicode(p_name)}"
    if not c.choice:
        return c.assume(NOT_FOUND, target=target)
    c.write(buffer, struct.pack("<IIII", 0, 4, 4, 1))  # partial information, REG_DWORD 1
    c.put32(p_length, 16)
    return c.assume(SUCCESS, target=target, detail="REG_DWORD 1")


def set_value(c: Call) -> Answer:
    handle, p_name, _, kind, buffer, size = c.args[:6]
    data = c.read(buffer, min(size, MAX_DATA)) or b""
    target = f"{c.handle(handle)}\\{c.unicode(p_name)}"
    shown = data.decode("utf-16-le", "replace").rstrip("\0") if kind in (1, 2) else data[:16].hex()
    return c.assume(SUCCESS, target=target, detail=f"type={kind} {shown}", data=data, data_kind="registry")


HANDLERS = {
    "NtOpenKey": open_key, "NtOpenKeyEx": open_key, "NtCreateKey": create_key,
    "NtQueryValueKey": query_value, "NtSetValueKey": set_value, "NtDeleteKey": acknowledge,
    "NtDeleteValueKey": acknowledge, "NtEnumerateKey": no_more_entries,
    "NtEnumerateValueKey": no_more_entries, "NtQueryKey": query_key, "NtSetInformationKey": set_key_information,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtOpenKey": (1,), "NtOpenKeyEx": (1, 3),
    "NtQueryKey": (1, 3), "NtSetInformationKey": (1, 3),
    "NtCreateKey": (1, 3, 5), "NtQueryValueKey": (2, 4), "NtSetValueKey": (2, 3, 5),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    name, args = c.name, c.args
    if name in ("NtOpenKey", "NtOpenKeyEx"):
        return object_exists(c)
    if name == "NtQueryValueKey":
        return ("value is 1",) if args[2] == 2 and args[4] >= 16 else ()
    return ()
