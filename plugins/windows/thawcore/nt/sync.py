# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Synchronisation objects, waiting and time."""

import struct
from dataclasses import dataclass, replace
from typing import List, Optional, Tuple

from .base import (
    ACCESS_VIOLATION, BAD_ARGUMENT, BAD_COUNT, BAD_TYPE, IMAGE, INFO_LENGTH_MISMATCH, INVALID_PARAMETER,
    LIMIT_EXCEEDED, MODIFY_STATE, MUTANT_NOT_OWNED, NAME_COLLISION, NAME_EXISTS, NO_YIELD_PERFORMED, NOT_IMPLEMENTED, PENDING,
    SELF_PROCESS, SELF_THREAD, SUCCESS, SYNCHRONIZE, TIMEOUT, UNMODELLED, Answer, Call, Signal, bad_handle,
    create_object, granted, in_image, key, lost, object_exists, object_missing, open_object,
)  # fmt: skip
from .process import Program, Thread, changed_thread, pending_apc, process_ends, process_state, shown_apc

INVALID_INFO_CLASS = 0xC0000003
TIMER_INFO = 48  # size of TIMER_SET_COALESCABLE_TIMER_INFO
NEVER = 1 << 62  # 100 ns units: programs give times that are thousands of years away for "no end"
OBJECTS = ("NtOpenEvent", "NtOpenSemaphore", "NtOpenMutant", "NtCreateEvent", "NtCreateSemaphore", "NtCreateMutant")

# Waits that hand something to the caller; success without it would send the thread astray
DELIVERIES = {
    "NtWaitForWorkViaWorkerFactory": "thread pool work",
    "NtRemoveIoCompletion": "an I/O completion", "NtRemoveIoCompletionEx": "an I/O completion",
    "NtAlpcSendWaitReceivePort": "an RPC message", "NtReplyWaitReceivePort": "an RPC message",
    "NtReplyWaitReceivePortEx": "an RPC message",
}  # fmt: skip
WAITS = ("NtWaitForSingleObject", "NtWaitForMultipleObjects", "NtWaitForMultipleObjects32")


@dataclass
class Timer(Signal):
    """A timer that the trace did something to.  ``count`` is 1 from when it goes off until it is set again or a
    wait clears it."""

    kind: str = "timer"
    name: str = ""
    due: Optional[int] = None  # system time at which it goes off next, None if it does not or if that is not known
    period: int = 0  # 100 ns units, 0 if it goes off only once


def _interval(c: Call, address: int) -> Optional[int]:
    """Relative wait in 100 ns units, None for infinite."""
    if not address:
        return None
    value = struct.unpack("<q", struct.pack("<Q", c.u64(address)))[0]
    if lost(value):
        return 0  # as a system time it would be thousands of years away
    return -value if value <= 0 else max(value - c.engine.clock(), 0)  # a positive one is a system time


def delay(c: Call) -> Answer:
    queued = pending_apc(c) if c.args[0] & 0xFF else None
    if queued:
        return queued
    interval = _interval(c, c.args[1]) or 0
    c.engine.advance_clock(interval)
    return Answer(SUCCESS, IMAGE, "", f"{interval // 10000} ms (skipped)")


def _has_memory(c: Call, address: int, size: int) -> bool:
    """Whether a result can go there.  The image does not say for sure whether memory can be written."""
    return lost(address) or c.engine.is_mapped(address) and c.engine.is_mapped(address + size - 1)


def get_object(c: Call) -> Answer:
    """NtCreate* and NtOpen*: they decide what the handle allows and in what state the object is."""
    p_handle, access, _, first, second = c.args[:5]
    creates, kind = c.name.startswith("NtCreate"), c.name.removeprefix("NtOpen").removeprefix("NtCreate").lower()
    if not _has_memory(c, p_handle, 8):
        return Answer(ACCESS_VIOLATION, IMAGE, "", f"handle to {p_handle:#x}")
    wrong = {"event": first > 1, "semaphore": not max(first, 1) <= second < 1 << 31}
    if creates and wrong.get(kind):
        return Answer(INVALID_PARAMETER, IMAGE, "", f"{first:#x}, {second:#x}")
    value, there = c.world.next_handle, in_image(c)
    reply = create_object(c) if creates else open_object(c)
    made = c.world.handles.get(value)
    if not made:
        return reply
    made.access = granted(kind, access)
    state = Signal(kind)
    if creates and reply.status == SUCCESS:
        begins = second if kind == "event" else first
        state.exact = not lost(begins)
        if kind == "semaphore":
            state.count, state.limit = first, second
        else:  # BOOLEAN, so only the lowest byte counts
            state.count, state.resets = int(begins & 0xFF > 0), first == 1
    elif there and kind == "semaphore":  # a program can keep a value in it, so the count must not be a guess
        state.count, state.limit = there[0].count
    for number, other in c.world.signals.items():
        known = c.world.handles.get(number)
        if known and made.name and (known.kind, key(known.name)) == (kind, key(made.name)):
            state = other  # the trace has this object open already
    c.world.signals[value] = state
    return reply


def _change(c: Call, kind: str, right: int, p_previous: int, amount: int = 1) -> Answer:
    """Give an event the state ``amount``, add ``amount`` to a semaphore or release a mutant once.
    """
    handle, target = c.args[0], c.handle(c.args[0])
    if p_previous and not _has_memory(c, p_previous, 4):
        return Answer(ACCESS_VIOLATION, IMAGE, target, f"previous state to {p_previous:#x}")
    if kind == "semaphore" and not 0 < amount < 1 << 31:
        return Answer(INVALID_PARAMETER, IMAGE, target, f"count={amount:#x}")
    if handle in (SELF_PROCESS, SELF_THREAD):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target)
    refused = bad_handle(c, handle, right, kind)
    if refused:
        return refused
    state = c.signal(handle, kind)
    status, previous, after = SUCCESS, state.count, amount
    if kind == "semaphore":
        after = previous + amount
        status = LIMIT_EXCEEDED if after > state.limit else SUCCESS
    elif kind == "mutant":
        owned = previous if state.exact else max(previous, 1)  # code that releases a mutant should have owned it
        previous, after = 1 - owned, owned - 1
        status = SUCCESS if owned else MUTANT_NOT_OWNED
    if status == SUCCESS:
        state.count = after
        c.put32(p_previous, previous)
    return Answer(status, IMAGE, target) if state.exact else c.assume(status, target=target)


def set_event(c: Call) -> Answer:
    return _change(c, "event", MODIFY_STATE, c.args[1])


def clear_event(c: Call) -> Answer:
    return _change(c, "event", MODIFY_STATE, c.args[1] if c.name == "NtResetEvent" else 0, 0)


def release_semaphore(c: Call) -> Answer:
    return _change(c, "semaphore", MODIFY_STATE, c.args[2], c.args[1])


def release_mutant(c: Call) -> Answer:
    return _change(c, "mutant", 0, c.args[1])  # any handle will do


def yield_execution(c: Call) -> Answer:
    return c.assume(NO_YIELD_PERFORMED)  # as if no other thread was ready


def _known_timer(c: Call, number: int) -> Optional[Timer]:
    """The timer as it is now, None if the trace did nothing to it.  Copies of its handle have the same name."""
    name, now = c.handle(number), c.engine.clock()
    states = [state for state in c.world.signals.values() if isinstance(state, Timer) and state.name == name]
    if not states:
        return None
    state = states[-1]  # the name can be that of a timer that is gone
    if state.due is not None and state.due <= now:
        state.count = 1
        state.due = state.due + ((now - state.due) // state.period + 1) * state.period if state.period else None
    return state


def _timer(c: Call, handle: int) -> Timer:
    """The timer.  Of one that the trace did not make, World.signals remembers from now on what the trace does to it.

    The key is no handle: World.signals has those of events and the like, and bad_handle asks it about closed ones.
    It is also not the one from create_timer: copies of a handle that is closed now can still use that timer.
    """
    number = handle & ~3
    return _known_timer(c, number) or c.world.signals.setdefault(~number - 1, Timer(name=c.handle(number)))


def create_timer(c: Call) -> Answer:
    p_handle, access, attributes, kind = c.args[:4]
    name, handles, signals = c.object_name(attributes), c.world.handles, c.world.signals
    if kind > 1:
        return Answer(BAD_ARGUMENT + 4, IMAGE, "", f"type={kind:#x}")
    if not _has_memory(c, p_handle, 8):
        return Answer(ACCESS_VIOLATION, IMAGE, "", f"handle to {p_handle:#x}")
    if name and (c.world.objects.get(key(name)) or "timer") != "timer":
        return c.assume(NAME_COLLISION, target=name)
    open_already = [known.name for known in handles.values() if known.kind == "timer" and key(known.name) == key(name)]
    unnamed = f"<timer {sum(isinstance(state, Timer) for state in signals.values()) + 1}>"
    value = c.new_handle(p_handle, "timer", open_already[0] if open_already else name or unnamed)
    handles[value].access = granted("event", access)  # timers have the same rights
    if name:
        c.world.objects[key(name)] = "timer"
    if not open_already:  # others can know the name, so whatever follows from it is an assumption
        signals[~value] = Timer(name=handles[value].name, exact=not name, resets=kind == 1)
    return c.assume(NAME_EXISTS if open_already else SUCCESS, target=name or "unnamed")


# SetWaitableTimer calls NtSetTimerEx.  The kernels of builds 19041 and 26100 check its arguments in the same order
def set_timer(c: Call) -> Answer:
    handle, place, routine, context, wakes, period, p_previous = c.args[:7]
    target, extended, late, size = c.handle(handle), c.name == "NtSetTimerEx", 0, 8
    if extended:
        kind, place, size = c.args[1:4]
        if size and place & 3:
            return Answer(NOT_IMPLEMENTED, UNMODELLED, target, f"{place:#x} is not aligned")
        if kind or size != TIMER_INFO:
            status = INVALID_INFO_CLASS if kind else INFO_LENGTH_MISMATCH
            return Answer(status, IMAGE, target, f"class={kind} length={size:#x}")
    if not _has_memory(c, place, size):
        return Answer(ACCESS_VIOLATION, IMAGE, target, f"time at {place:#x}")
    data = c.read(place, size)
    if data is None or lost(struct.unpack_from("<Q", data)[0]):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, f"time at {place:#x} is not in the image")
    due = struct.unpack_from("<q", data)[0]
    if extended:
        routine, context, wakes, period, late, p_previous = struct.unpack_from("<3Q2IQ", data, 8)
    else:
        wakes &= 0xFF
    if period >> 31:
        return Answer(BAD_ARGUMENT + (3 if extended else 6), IMAGE, target, f"period={period:#x}")
    now = c.engine.clock()
    at = due if due > 0 else now - due
    shown = [f"in {max(at - now, 0) // 10000} ms", period and f"every {period} ms", late and f"up to {late} ms late"]
    shown += [wakes and "wakes the computer", routine and f"then {shown_apc(c, routine, context)}"]
    detail = ", ".join(filter(None, shown))
    unknown = Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    if handle == SELF_PROCESS or extended and wakes:
        return unknown
    refused = bad_handle(c, handle, MODIFY_STATE) or bad_handle(c, handle, MODIFY_STATE, "timer")
    if refused:
        return replace(refused, detail=detail)
    if p_previous and not _has_memory(c, p_previous, 1):
        return Answer(ACCESS_VIOLATION, IMAGE, target, f"previous state to {p_previous:#x}")
    if routine or wakes or -due >= NEVER:
        return unknown
    state = _timer(c, handle)
    c.write(p_previous, bytes([state.count]))
    state.count, state.due, state.period = 0, at if at - now < NEVER else None, period * 10000
    state.exact &= not late  # it goes off as early as it can
    sure = state.exact and not lost(p_previous)
    return Answer(SUCCESS, IMAGE, target, detail) if sure else c.assume(SUCCESS, target=target, detail=detail)


def cancel_timer(c: Call) -> Answer:
    handle, p_state = c.args[:2]
    target = c.handle(handle)
    if p_state and not _has_memory(c, p_state, 1):
        return Answer(ACCESS_VIOLATION, IMAGE, target, f"state to {p_state:#x}")
    if handle in (SELF_PROCESS, SELF_THREAD):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target)
    refused = bad_handle(c, handle, MODIFY_STATE, "timer")
    if refused:
        return refused
    state = _timer(c, handle)
    c.write(p_state, bytes([state.count]))
    state.due = None  # if it has gone off, it stays so
    sure = state.exact and not lost(p_state)
    return Answer(SUCCESS, IMAGE, target) if sure else c.assume(SUCCESS, target=target)


def _ready(state: Signal) -> bool:
    return state.count > 0 or state.kind == "mutant" and state.exact  # no other thread owns it


def _waited(c: Call) -> Tuple[List[Signal], Optional[int], Optional[Answer]]:
    """States of the objects, which of them ends the wait at once (None: none that is known), and the answer
    if the call cannot wait at all.  Changes nothing."""
    count, p_handles, kind = c.args[:3]
    single = c.name == "NtWaitForSingleObject"
    width = 4 if c.name == "NtWaitForMultipleObjects32" else 8
    p_timeout, size = c.args[2 if single else 4], width * count
    status = 0
    if not single and not 0 < count <= 64:
        status = BAD_COUNT
    elif not single and kind > 1:
        status = BAD_TYPE
    elif p_timeout and not _has_memory(c, p_timeout, 8) or not single and not _has_memory(c, p_handles, size):
        status = ACCESS_VIOLATION
    if status:
        return [], None, Answer(status, IMAGE)
    data = struct.pack("<Q", count) if single else c.read(p_handles, size) or b""
    values = struct.unpack(f"<{len(data) // width}{'i' if width == 4 else 'q'}", data)
    handles = [value & (1 << 64) - 1 for value in values]
    known, numbers = c.world.signals, [handle & ~3 for handle in handles]
    states = [known.get(n) or changed_thread(c, n) or _known_timer(c, n) or process_state(c, n) or Signal("") for n in numbers]
    refused = next(filter(None, (bad_handle(c, handle, SYNCHRONIZE) for handle in handles if handle < SELF_THREAD)), None)
    ready = [_ready(state) for state in states]
    if single or kind == 1:
        return states, ready.index(True) if True in ready else None, refused
    if len({id(state) for state in states}) < len(states):
        refused = refused or Answer(NOT_IMPLEMENTED, UNMODELLED, "", "waits for one object twice")
    return states, 0 if ready and all(ready) else None, refused


def _limit(c: Call) -> Optional[int]:
    """How long the call waits at most, in 100 ns units, None if there is no end."""
    interval = _interval(c, c.args[2 if c.name == "NtWaitForSingleObject" else 4])
    return None if interval is None or interval >= NEVER else interval


def _alarm(c: Call, states: List[Signal]) -> Tuple[Optional[int], Optional[int], bool]:
    """What timers do for a wait that no object ends at once: when they go off (None: not within the limit), which
    object can only be signaled by another thread (None: there is none), and whether the timers end the wait."""
    every, limit = c.name != "NtWaitForSingleObject" and c.args[2] == 0, _limit(c)
    dues = {i: state.due if isinstance(state, Timer) else None for i, state in enumerate(states) if not _ready(state)}
    other = next((i for i, due in dues.items() if due is None), None)
    until = (max if every else min)((due - c.engine.clock() for due in dues.values() if due is not None), default=None)
    if until is not None and limit is not None and until > limit:
        until = None
    return until, other, until is not None and not (every and other is not None)


# Where Windows would block, this assumes an answer.
def wait(c: Call) -> Answer:
    single = c.name == "NtWaitForSingleObject"
    every = not single and c.args[2] == 0
    limit = _limit(c)
    target = c.handle(c.args[0]) if single else f"{c.args[0] & 0xFF} objects"
    detail = "infinite" if limit is None else f"{limit // 10000} ms"
    states, first, refused = _waited(c)
    if refused:
        return replace(refused, target=target)
    queued = pending_apc(c) if c.args[1 if single else 3] & 0xFF else None
    if queued:
        return queued
    seen, sure = states if every or first is None else states[: first + 1], first is not None
    if first is None:
        until, other, ends = _alarm(c, states)
        if limit is not None and not ends and not c.choice:
            c.engine.advance_clock(limit)
            return c.assume(TIMEOUT, target=target, detail=detail)
        if until is not None and (every or other is None or not c.choice):
            detail += f", timer after {until // 10000} ms"
            c.engine.advance_clock(until)
            first, sure = _waited(c)[1], other is None and not c.choice
    status = first if first is not None else 0 if every else other or 0
    exact = sure and all(state.exact for state in seen)
    for state in states if every else states[status : status + 1]:
        if not state.kind:  # nothing is known about the object: it may be a thread, and that has ended now
            c.world.signals[-1] = Thread(count=1)  # no handle has this number
        elif isinstance(state, Program):
            process_ends(c, state.pid)
        if state.kind == "mutant":
            state.count += 1
        elif state.kind == "semaphore":
            state.count = max(state.count - 1, 0)
        else:
            state.count = int(state.resets is False)
        state.exact &= first is not None  # else another thread must have changed it
    return Answer(status, IMAGE, target, detail) if exact else c.assume(status, target=target, detail=detail)


def idle(c: Call) -> Answer:
    """The wait ends with data (a work item, a message).  Without it, there is nothing to go on with."""
    return Answer(PENDING, IMAGE, stop=f"thread waits for {DELIVERIES[c.name]}")


def query_counter(c: Call) -> Answer:
    c.put64(c.args[0], c.engine.clock())
    c.put64(c.args[1], 10_000_000)
    return Answer(SUCCESS, IMAGE)


def system_time(c: Call) -> Answer:
    c.put64(c.args[0], c.engine.clock())
    return Answer(SUCCESS, IMAGE)


HANDLERS = {
    **{name: get_object for name in OBJECTS},
    "NtSetEvent": set_event, "NtResetEvent": clear_event, "NtClearEvent": clear_event,
    "NtReleaseMutant": release_mutant, "NtReleaseSemaphore": release_semaphore, "NtYieldExecution": yield_execution,
    "NtCreateTimer": create_timer, "NtSetTimer": set_timer, "NtSetTimerEx": set_timer, "NtCancelTimer": cancel_timer,
    "NtDelayExecution": delay, **{name: wait for name in WAITS},
    "NtWaitForWorkViaWorkerFactory": idle,
    "NtRemoveIoCompletion": idle, "NtRemoveIoCompletionEx": idle,
    "NtQueryPerformanceCounter": query_counter, "NtQuerySystemTime": system_time,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtOpenEvent": (1,), "NtOpenSemaphore": (1,), "NtOpenMutant": (1,),
    "NtCreateEvent": (1, 3), "NtCreateSemaphore": (1, 3, 4), "NtCreateMutant": (1,),
    "NtReleaseSemaphore": (1,), "NtWaitForMultipleObjects": (0, 2), "NtWaitForMultipleObjects32": (0, 2),
    "NtCreateTimer": (1, 3), "NtSetTimer": (5,), "NtSetTimerEx": (1, 3),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    name, args = c.name, c.args
    if name in OBJECTS and not _has_memory(c, args[0], 8):
        return ()
    if name in ("NtOpenMutant", "NtOpenEvent", "NtOpenSemaphore"):
        return object_exists(c)
    if name == "NtCreateMutant":
        target = c.object_name(args[2])
        return object_missing(c) or (("mutant already exists",) if target and not c.world.objects.get(key(target)) else ())
    if name in ("NtCreateEvent", "NtCreateSemaphore"):
        return object_missing(c)
    if name in WAITS:
        states, first, refused = _waited(c)
        if first is not None or refused:
            return ()
        _, other, ends = _alarm(c, states)
        return ("object signaled",) if (other if ends else _limit(c)) is not None else ()
    return ()
