# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Window messages, the keyboard and the clipboard."""

import struct
from dataclasses import dataclass, replace
from typing import List, Optional, Tuple

from . import sync
from .base import ASSUMED, IMAGE, MAX_DATA, NOT_IMPLEMENTED, PENDING, SUCCESS, TIMEOUT, UNMODELLED, Answer, Call, Signal
from .process import pending_apc

# What a window message can be, for a thread that waits for one: message, wParam, lParam.
# There is no window in them, so they are messages to the thread itself.
MESSAGES = {
    "timer message arrives": (0x113, 1, 0),
    "key press arrives": (0x100, 0x41, 0x1E0001),  # WM_KEYDOWN, the letter A
}
QUIT = "program is told to quit"  # WM_QUIT, the only message that makes GetMessage return 0
# Where World.signals has the message that lies in the queue of the thread, and where it has WM_QUIT.  Windows keeps
# that one apart, so it can wait there together with another one.  Other negative numbers there are made from handles,
# so they are -4 or lower, or it is -1.
QUEUE, LAST = -2, -3
POSTED = 0x108  # QS_POSTMESSAGE and QS_ALLPOSTMESSAGE: what a wait has to ask for to be ended by such a message
SIGNALED = "object signaled"
KEY_PRESSED = "key is pressed"
COPIED = "clipboard holds a wallet address"
ADDRESS = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"  # Bitcoin.  The example in the Bitcoin Wiki (Address), its checksum is right
TEXT = {1: ("CF_TEXT", "latin-1"), 7: ("CF_OEMTEXT", "latin-1"), 13: ("CF_UNICODETEXT", "utf-16-le")}
MAX_SHOWN = 100  # characters of a text
BUFFER_TOO_SMALL = 0xC0000023


@dataclass
class Message(Signal):
    """A message to the thread.  ``kind`` is the choice that brings it, ``count`` is 1 until the thread looks for
    messages."""

    code: int = 0  # the exit code that comes with WM_QUIT


def _content(choice: str, code: int = 0) -> Tuple[int, int, int]:
    return (0x12, code, 0) if choice == QUIT else MESSAGES.get(choice, (0, 0, 0))


def _describe(choice: str) -> str:
    return "WM_QUIT" if choice == QUIT else f"message {_content(choice)[0]:#x}"


def _fits(c: Call, choice: str) -> bool:
    """Whether NtUserGetMessage or NtUserPeekMessage asks for messages with this number that somebody posted."""
    low, high, flags = c.args[2:5]
    sources = flags >> 16 if c.name == "NtUserPeekMessage" else 0  # PM_QS_*, 0 for all; 0x98 are posted ones
    if sources and not sources & 0x98:
        return False
    number, high = _content(choice)[0], high or 0xFFFFFFFF
    # A range that ends before it begins asks for all numbers outside of it
    return choice == QUIT or (low <= number <= high if low <= high else not high <= number <= low)


def _put(c: Call, entry: Message) -> None:
    c.world.signals[LAST if entry.kind == QUIT else QUEUE] = entry


def _messages(c: Call) -> List[Message]:
    """What waits for the thread, in the order in which it comes up."""
    return [c.world.signals[place] for place in (QUEUE, LAST) if place in c.world.signals]


def _queued(c: Call) -> Optional[Message]:
    """The message that the call gets, None if there is none or if it asks for others only.  WM_QUIT passes all filters,
    but it does not come up as long as another message is there, even one that the call does not ask for."""
    waiting = _messages(c)
    if not waiting:
        return None
    # A message without a window does not come up if the call names one
    here = waiting[0].kind == QUIT or c.args[1] in (0, 1, 0xFFFF, (1 << 64) - 1)
    return waiting[0] if here and _fits(c, waiting[0].kind) else None


def _sleep(c: Call, what: str = "a window message", **more) -> Answer:
    """The call does not return.  The image shows that only for a thread that was in the call already."""
    return Answer(PENDING, IMAGE if c.pending else ASSUMED, stop=f"thread waits for {what}", **more)


def message(c: Call) -> Answer:
    """NtUserGetMessage and NtUserPeekMessage.  A result of 0 means WM_QUIT for the first one."""
    peeks = c.name == "NtUserPeekMessage"
    for entry in _messages(c):
        entry.count = 0  # not new any more, even if the call asks for others
    found = Message(c.choice) if c.choice else _queued(c)
    if not found and peeks:
        return c.assume(0, detail="no message")
    if not found:
        return _sleep(c)
    number, wparam, lparam = _content(found.kind, found.code)
    # MSG: window, message, wParam, lParam, time, point
    time = (c.engine.clock() // 10000) & 0xFFFFFFFF
    c.write(c.args[0], struct.pack("<QI4xQQIii4x", 0, number, wparam, lparam, time, 0, 0))
    if peeks and not c.args[4] & 1:  # PM_REMOVE
        _put(c, found)
    elif not c.choice:
        del c.world.signals[LAST if found.kind == QUIT else QUEUE]
    return c.assume(int(peeks or found.kind != QUIT), detail=_describe(found.kind))


def post_quit(c: Call) -> Answer:
    """Nothing outside of the thread has a say in this.  A second call only replaces the exit code."""
    _put(c, Message(QUIT, 1, code=c.args[0]))
    return Answer(1, IMAGE, detail=f"exit code {c.args[0]:#x}")


def wait_message(c: Call) -> Answer:
    """The message that ends the wait stays in the queue.  One that the thread has seen before does not end it."""
    if c.choice:
        _put(c, Message(c.choice, 1))
    new = [entry for entry in _messages(c) if entry.count]
    if not new:
        return _sleep(c)
    for entry in new:
        entry.count = 0
    return c.assume(1, detail=_describe(new[0].kind))


def key_state(c: Call) -> Answer:
    return c.assume(0x8001 if c.choice else 0, detail=f"key {c.args[0] & 0xFF:#x}")


def _strange(c: Call) -> bool:
    """NtUserMsgWaitForMultipleObjectsEx is to wait for all objects at once, for too many, or in an unknown way."""
    return c.args[0] > 63 or bool(c.args[4] & ~6)


def _wakes(c: Call) -> str:
    """The choice that brought the message that ends NtUserMsgWaitForMultipleObjectsEx, "" if none does."""
    mask, flags = c.args[3:5]
    ends = [entry.kind for entry in _messages(c) if entry.count or flags & 4]
    return ends[0] if ends and mask & POSTED and not _strange(c) else ""


def _objects(c: Call) -> Call:
    """NtUserMsgWaitForMultipleObjectsEx without the messages and without an end."""
    return replace(c, name="NtWaitForMultipleObjects", args=[*c.args[:2], 1, 0, 0])


def _awaited(c: Call) -> Tuple[bool, Optional[int], bool]:
    """Whether the objects are of no use, after how many 100 ns units one of them ends the wait (None: that is not
    known), and whether another thread could end it earlier by signaling one.  Changes nothing."""
    if _strange(c) or not c.args[0]:
        return _strange(c), None, False
    objects = _objects(c)
    states, first, refused = sync._waited(objects)
    if refused or first is not None:
        return refused is not None, 0, False
    due, other, _ = sync._alarm(objects, states)
    return False, due, due is None or other is not None


# Where Windows would block without an end, the trace ends: what comes may be a message, and that is data.
def message_wait(c: Call) -> Answer:
    """NtUserMsgWaitForMultipleObjectsEx: handles, a timeout in milliseconds and messages"""
    count, _, timeout, _, flags = c.args[:5]
    limit = None if timeout == 0xFFFFFFFF else timeout * 10000
    target, detail = f"{count} objects" if count else "", "infinite" if limit is None else f"{timeout} ms"
    if c.choice and c.choice != SIGNALED:
        _put(c, Message(c.choice, 1))
    if _wakes(c):
        return c.assume(count, target=target, detail=_describe(_wakes(c)))
    refused, due, _ = _awaited(c)
    if refused:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target)
    queued = pending_apc(c) if flags & 2 else None
    if queued:
        return queued
    if c.choice == SIGNALED or due is not None and (limit is None or due <= limit):
        reply = sync.wait(_objects(c))
        return c.assume(reply.status, target=target, detail=reply.detail.replace("infinite", detail))
    if limit is None:
        return _sleep(c, "an object or a window message" if count else "a window message", target=target)
    c.engine.advance_clock(limit)
    return c.assume(TIMEOUT, target=target, detail=detail)


# --- clipboard ----------------------------------------------------------------------
#
# The image does not tell what is in it.  So it is empty until the trace, or exploration, puts something into it.  The
# kernel only has handles for it: NtUserConvertMemHandle makes one of the bytes that the program gives to
# SetClipboardData, and NtUserCreateLocalMemHandle gets them back for GetClipboardData, which ``lookup`` answers.


def _keep(c: Call, data: bytes) -> int:
    """A handle for new memory of the clipboard.  The lower half of those that Windows gives is never 0."""
    memory = c.world.clipboard.memory
    handle = len(memory) + 1 << 16
    memory[handle] = data
    return handle


def _source(c: Call, kind: int) -> int:
    """The format that a program gets if it asks for ``kind``, 0 for none.  Windows turns each kind of text into the others."""
    formats = c.world.clipboard.formats
    return kind if kind in formats else next((other for other in TEXT if kind in TEXT and other in formats), 0)


def _copy_address(c: Call) -> None:
    """If exploration wants it, somebody copies the address, and that replaces what was there."""
    if c.choice:
        c.world.clipboard.formats = {13: _keep(c, (ADDRESS + "\0").encode("utf-16-le"))}
        c.world.clipboard.changes += 1


def nothing_copied(c: Call, kind: int) -> Tuple[str, ...]:
    """What if there were text?  Not any text: programs that watch the clipboard look for something that they can use."""
    return (COPIED,) if kind in TEXT and not _source(c, kind) else ()


def copied(c: Call, kind: int) -> int:
    """The handle to what is in the clipboard in this format, 0 for nothing."""
    _copy_address(c)
    clipboard, there = c.world.clipboard, _source(c, kind)
    data = clipboard.memory.get(clipboard.formats.get(there, 0))
    if there != kind and data is not None:
        clipboard.formats[kind] = _keep(c, _text(data, there).encode(TEXT[kind][1], "replace"))
    return clipboard.formats.get(kind, 0)


def put_text(c: Call, kind: int, handle: int, data: bytes) -> None:
    """The program puts what ``data`` begins with into the clipboard.  Of other things than texts, the size is not known."""
    if data and kind in TEXT:
        handle = _keep(c, _text(data, kind).encode(TEXT[kind][1], "replace"))
    c.world.clipboard.formats[kind] = handle
    c.world.clipboard.changes += 1


def _text(data: bytes, kind: int) -> str:
    return data.decode(TEXT[kind][1], "replace").split("\0")[0] + "\0"


def format_name(kind: int) -> str:
    return TEXT[kind][0] if kind in TEXT else f"format {kind:#x}"


def content(c: Call, kind: int) -> str:
    """What is in the clipboard in this format, for people."""
    clipboard = c.world.clipboard
    data = clipboard.memory.get(clipboard.formats.get(kind, 0))
    if data is None and kind not in clipboard.formats:
        return "nothing in this format" if clipboard.formats else "the clipboard is empty"
    if data is None:
        return "not known what"
    text = _text(data, kind)[:-1] if kind in TEXT else ""
    if len(text) > MAX_SHOWN:
        return f"{text[:MAX_SHOWN]!r}..., {len(text)} characters"
    return repr(text) if text else f"{len(data)} bytes"


# That another program has it open is not modelled
def open_clipboard(c: Call) -> Answer:
    c.put32(c.args[1], 0)  # user32.dll need not throw its copies away: no handle comes back here with another content
    return c.assume(1)


# ``copied`` makes the other kinds of text, not this call
def close_clipboard(c: Call) -> Answer:
    return c.assume(1)


def empty_clipboard(c: Call) -> Answer:
    c.world.clipboard.formats = {}
    c.world.clipboard.changes += 1
    return c.assume(1)


def format_available(c: Call) -> Answer:
    _copy_address(c)
    kind, there = c.args[0], _source(c, c.args[0]) > 0
    return c.assume(int(there), target=format_name(kind), detail="" if there else content(c, kind))


# Only good to see whether it changes
def clipboard_changes(c: Call) -> Answer:
    _copy_address(c)
    return c.assume(1 + c.world.clipboard.changes)


def clipboard_data(c: Call) -> Answer:
    kind, handle = c.args[0], copied(c, c.args[0])
    if handle:
        c.write(c.args[1], struct.pack("<4I", kind, handle in c.world.clipboard.memory, 0, 0))
    return c.assume(handle, target=format_name(kind), detail=content(c, kind))


def set_clipboard_data(c: Call) -> Answer:
    kind, handle, flags = c.args[:3]
    if not kind or 0 < handle <= 4:
        return Answer(0, IMAGE, format_name(kind), f"handle {handle:#x} is refused")
    c.world.clipboard.formats[kind] = handle
    c.world.clipboard.changes += c.u32(flags + 4) != 0
    return c.assume(1, target=format_name(kind), detail=content(c, kind))


def to_clipboard(c: Call) -> Answer:
    address, size = c.args[:2]
    data = c.read(address, size) if size <= MAX_DATA else None
    if data is None:
        return Answer(0, UNMODELLED, detail=f"{size} bytes, not copied")
    return c.assume(_keep(c, data), detail=f"{size} bytes")


def from_clipboard(c: Call) -> Answer:
    handle, address, room, needed = c.args[:4]
    data = c.world.clipboard.memory.get(handle)
    if data is None:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, f"<handle {handle:#x}>")
    c.put32(needed, len(data))
    fits = address and room >= len(data)
    if fits:
        c.write(address, data)
    return c.assume(SUCCESS if fits else BUFFER_TOO_SMALL, detail=f"{len(data)} bytes")


# WM_CLIPBOARDUPDATE never comes
def clipboard_listener(c: Call) -> Answer:
    return c.assume(1, target=f"window {c.args[0]:#x}") if c.args[0] else Answer(0, IMAGE, "no window", "refused")


HANDLERS = {
    "NtUserGetMessage": message, "NtUserPeekMessage": message, "NtUserWaitMessage": wait_message,
    "NtUserMsgWaitForMultipleObjectsEx": message_wait, "NtUserPostQuitMessage": post_quit,
    "NtUserGetAsyncKeyState": key_state, "NtUserGetKeyState": key_state,
    "NtUserOpenClipboard": open_clipboard, "NtUserCloseClipboard": close_clipboard, "NtUserEmptyClipboard": empty_clipboard,
    "NtUserIsClipboardFormatAvailable": format_available, "NtUserGetClipboardSequenceNumber": clipboard_changes,
    "NtUserGetClipboardData": clipboard_data, "NtUserSetClipboardData": set_clipboard_data,
    "NtUserConvertMemHandle": to_clipboard, "NtUserCreateLocalMemHandle": from_clipboard,
    "NtUserAddClipboardFormatListener": clipboard_listener,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtUserGetMessage": (2, 3), "NtUserPeekMessage": (2, 3, 4),
    "NtUserMsgWaitForMultipleObjectsEx": (0, 2, 3, 4), "NtUserPostQuitMessage": (0,),
    "NtUserIsClipboardFormatAvailable": (0,), "NtUserGetClipboardData": (0,), "NtUserSetClipboardData": (0,),
    "NtUserConvertMemHandle": (1,), "NtUserCreateLocalMemHandle": (2,),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    if c.name in ("NtUserGetMessage", "NtUserPeekMessage"):
        if _queued(c):
            return ()
        # As long as another message is there, WM_QUIT would not come up either
        return tuple(choice for choice in (*MESSAGES, QUIT) if _fits(c, choice) and (choice != QUIT or not _messages(c)))
    if c.name == "NtUserWaitMessage":
        return () if any(entry.count for entry in _messages(c)) else (*MESSAGES, QUIT)
    if c.name in ("NtUserGetAsyncKeyState", "NtUserGetKeyState"):
        return (KEY_PRESSED,)
    if c.name in ("NtUserGetClipboardData", "NtUserIsClipboardFormatAvailable"):
        return nothing_copied(c, c.args[0])
    if c.name == "NtUserGetClipboardSequenceNumber":
        return nothing_copied(c, 13)
    if c.name == "NtUserMsgWaitForMultipleObjectsEx":
        refused, due, helped = _awaited(c)
        if _wakes(c) or refused or due == 0:
            return ()
        messages = (*MESSAGES, QUIT) if c.args[3] & POSTED else ()
        queued = pending_apc(c) if c.args[4] & 2 else None  # only a message comes before that
        return (*messages, SIGNALED) if helped and not queued else messages
    return ()
