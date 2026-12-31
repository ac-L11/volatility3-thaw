"""Events, semaphores, mutants and timers: what is said about those that the trace did not make, whose state is not in
the image yet, and what is asked about them."""
import struct

import pytest
from fakewin import CONTEXT, INJECTED, FakeProcess
from test_arguments import attributes
from thawcore import engine, kernel

TOP = 1 << 64
EVENT, OTHER, SEMAPHORE, MUTANT, TIMER = 0x40, 0x44, 0x48, 0x4C, 0x54  # handles from the image
SECOND = CONTEXT + 0x300  # a timeout of one second
OUT = CONTEXT + 0x800
TIMEOUT = 0x102
SIGNALED, QUIET = (0, "assumed"), (TIMEOUT, "assumed")


@pytest.fixture(scope="module")
def process():
    return engine.Process(FakeProcess(b"\xc3"))


def start(process, page=b""):
    page = page.ljust(0x300, b"\0") + struct.pack("<q", -10_000_000)
    return engine.Engine(process, engine.State(process.source.start(), {CONTEXT: page.ljust(0x1000, b"\0")}, last_unbacked=INJECTED))


def ask(run, name, *args, choice=None):
    return kernel.answer(kernel.Call(name, run, [*args, *[0] * (12 - len(args))], choice))


def number(run, at=OUT, size=8):
    return int.from_bytes(run.read(at, size), "little", signed=size == 4)


def handles(run, *values):
    run.write(CONTEXT + 0x400, struct.pack(f"<{len(values)}Q", *values))
    return len(values), CONTEXT + 0x400


def make(run, kind, *values, name=0):
    assert ask(run, "NtCreate" + kind, OUT, 0x1F0003, name, *values).status == 0
    return number(run)


def look(run, handle):
    """A wait of one second: its answer, and whether to ask what else it could be."""
    args = [handle, 0, SECOND]
    asked = kernel.alternatives(kernel.Call("NtWaitForSingleObject", run, args + [0] * 9))
    before = run.clock()
    reply = ask(run, "NtWaitForSingleObject", *args)
    assert (run.clock() > before) == (reply.status == TIMEOUT) == bool(asked)
    return reply.status, reply.basis


def test_an_event_that_the_trace_set_ends_one_wait(process):
    run = start(process)
    assert look(run, EVENT) == QUIET
    for previous in (0, 1):
        reply = ask(run, "NtSetEvent", EVENT, OUT)
        assert (reply.status, reply.basis, number(run, size=4)) == (0, "assumed", previous) and "0x40" in reply.target
    assert [look(run, EVENT + 3), look(run, EVENT), look(run, OTHER)] == [SIGNALED, QUIET, QUIET]  # the wait may have cleared it
    ask(run, "NtSetEvent", EVENT)
    assert (ask(run, "NtResetEvent", EVENT, OUT).basis, number(run, size=4)) == ("assumed", 1)
    ask(run, "NtSetEvent", EVENT + 1)  # the two lowest bits do not count
    assert look(run, EVENT) == SIGNALED
    ask(run, "NtSetEvent", EVENT)
    ask(run, "NtClearEvent", EVENT, 1)
    assert look(run, EVENT) == QUIET


def test_a_semaphore_ends_as_many_waits_as_the_trace_released(process):
    run = start(process)
    for previous in (0, 1):
        assert ask(run, "NtReleaseSemaphore", SEMAPHORE, 1, OUT).basis == "assumed" and number(run, size=4) == previous
    assert [look(run, SEMAPHORE) for _ in range(3)] == [SIGNALED, SIGNALED, QUIET]
    assert [ask(run, "NtReleaseSemaphore", SEMAPHORE, 0x7FFFFFFF).status for _ in range(2)] == [0, 0xC0000047]  # no semaphore counts that far


def test_a_mutant_is_taken_to_be_owned_by_who_releases_it(process):
    run = start(process)
    for _ in range(2):
        reply = ask(run, "NtReleaseMutant", MUTANT, OUT)
        assert (reply.status, reply.basis, number(run, size=4)) == (0, "assumed", 0)
    assert look(run, MUTANT) == QUIET
    ask(run, "NtWaitForSingleObject", MUTANT)
    ask(run, "NtWaitForSingleObject", MUTANT)
    assert look(run, MUTANT) == SIGNALED  # its owner never has to wait
    assert (ask(run, "NtReleaseMutant", MUTANT, OUT).status, number(run, size=4)) == (0, -2)


@pytest.mark.parametrize("options", (2, 3))  # 3 closes the original
def test_a_copy_of_a_handle_from_the_image_is_the_same_object(process, options):
    run = start(process)
    ask(run, "NtSetEvent", OTHER)
    copies = []
    for handle in (EVENT, OTHER):
        assert ask(run, "NtDuplicateObject", TOP - 1, handle, TOP - 1, OUT, 0, 0, options).status == 0
        copies.append(number(run))
    assert look(run, copies[1]) == SIGNALED  # what was done before the copy
    ask(run, "NtSetEvent", copies[0])
    if options == 2:
        assert look(run, EVENT) == SIGNALED and look(run, copies[0]) == QUIET
        ask(run, "NtReleaseSemaphore", SEMAPHORE, 1)
        ask(run, "NtDuplicateObject", TOP - 1, SEMAPHORE, TOP - 1, OUT, 0, 0, 2)
        ask(run, "NtClose", number(run))
        assert look(run, SEMAPHORE) == SIGNALED  # closing the copy changes nothing
    else:
        assert look(run, copies[0]) == SIGNALED


def test_a_branch_has_its_own_objects_but_copies_stay_together(process):
    run = start(process)
    event = make(run, "Event", 0, 0)
    ask(run, "NtDuplicateObject", TOP - 1, event, TOP - 1, OUT, 0, 0, 2)
    copy, branch = number(run), engine.Engine(process, run.snapshot())
    ask(branch, "NtSetEvent", copy)
    assert look(branch, event) == (0, "image")
    assert look(run, event) == QUIET


def test_what_a_copy_takes_over(process):
    run = start(process, attributes(CONTEXT, "\\??\\C:\\a"))
    event = make(run, "Event", 0, 0)
    for access, status in ((1 << 28, 0), (1 << 25, 0), (1 << 30, 0), (0x1F0003, 0), (1 << 32 | 2, 0), (1 << 29, 0xC0000022), (0x100000, 0xC0000022)):
        ask(run, "NtDuplicateObject", TOP - 1, event, TOP - 1, OUT, access)
        assert ask(run, "NtSetEvent", number(run)).status == status
    ask(run, "NtCreateFile", OUT, 0, CONTEXT, CONTEXT + 0x900, 0, 0, 0, 2)
    file = number(run)
    ask(run, "NtWriteFile", file, 0, 0, 0, CONTEXT + 0x900, CONTEXT, 16)
    ask(run, "NtReadFile", file, 0, 0, 0, CONTEXT + 0x900, CONTEXT + 0xA00, 6)
    ask(run, "NtDuplicateObject", TOP - 1, file, TOP - 1, OUT)
    assert ask(run, "NtReadFile", number(run), 0, 0, 0, CONTEXT + 0x900, CONTEXT + 0xA00, 6).position == 6


def test_a_wait_for_any_object_tells_which_one(process):
    run = start(process)
    off, on = make(run, "Event", 0, 0), make(run, "Event", 0, 1)
    wait = lambda *values, kind=1: ask(run, "NtWaitForMultipleObjects", *handles(run, *values), kind, 0, SECOND)  # noqa: E731
    for values, status, basis in (
        ((off, on), 1, "image"), ((EVENT, on), 1, "assumed"), ((on, EVENT), 0, "image"), ((off, EVENT), 0x102, "assumed"), ((TOP - 1, on), 1, "assumed"),
    ):  # fmt: skip
        reply = wait(*values)
        assert (reply.status, reply.basis, reply.target) == (status, basis, "2 objects")
    assert [wait(on, other, kind=0).status for other in (EVENT, on + 4, 0)] == [0x102, 0x102, 0xC0000008]
    paged_out = process.source.kernel32["PagedOut"]  # nothing is known about these handles
    assert [ask(run, "NtWaitForMultipleObjects", 2, paged_out, kind, 0, SECOND).status for kind in (0, 1)] == [0x102, 0x102]
    ask(run, "NtSetEvent", EVENT)
    assert [(r.status, r.basis) for r in (wait(on, EVENT, kind=0), wait(on, EVENT, kind=0))] == [SIGNALED, QUIET]


def test_handles_of_32bit_code_have_4_bytes(process):
    """Apart from that, a wait for several objects is the same: the answer, what it rests on, the time and the question."""
    def both(prepare, count, kind=1, alertable=0, limit=SECOND, choice=None):
        found = []
        for name, letter in (("NtWaitForMultipleObjects", "q"), ("NtWaitForMultipleObjects32", "i")):
            run = start(process)
            values = prepare(run)
            run.write(CONTEXT + 0x400, struct.pack(f"<{len(values)}{letter}", *values))
            args = [count, CONTEXT + 0x400, kind, alertable, limit]
            asked, before = kernel.alternatives(kernel.Call(name, run, args + [0] * 7)), run.clock()
            reply = ask(run, name, *args, choice=choice)
            found.append((reply.status, reply.basis, reply.target, reply.detail, run.clock() - before, asked))
        assert found[0] == found[1]
        return found[0][:2]

    def timer(run):
        made = make(run, "Timer", 1)
        run.write(CONTEXT + 0x700, struct.pack("<q", -3_000_000))
        ask(run, "NtSetTimer", made, CONTEXT + 0x700)
        return [EVENT, made]

    def queued(run):
        ask(run, "NtQueueApcThread", TOP - 2, INJECTED, 1, 2, 3)
        return [EVENT]

    seen = lambda run: [make(run, "Event", 0, 0), make(run, "Event", 0, 1)]  # noqa: E731
    from_image = lambda run: [EVENT, OTHER]  # noqa: E731
    assert both(from_image, 2) == QUIET and both(from_image, 2, kind=0) == QUIET
    assert both(from_image, 2, limit=0) == SIGNALED and both(from_image, 2, choice="object signaled") == (0, "forced")
    assert both(seen, 2) == (1, "image") and both(seen, 2, kind=0) == QUIET
    assert both(timer, 2) == (1, "assumed")
    assert both(queued, 1, alertable=1) == (0xC0000002, "unmodelled") and both(queued, 1) == QUIET
    # The sign is kept: these are the process itself, a number that no handle has, and one with bits that do not count
    assert both(lambda run: [-1, *seen(run)], 3) == (2, "assumed") and both(lambda run: [EVENT, -3 & ~3], 2) == (0xC0000008, "image")
    assert both(lambda run: [value + 3 for value in seen(run)], 2) == (1, "image")
    assert both(lambda run: [EVENT] * 64, 64) == QUIET and both(from_image, 0) == both(from_image, 65) == (0xC00000EF, "image")
    assert both(from_image, 2, kind=2) == (0xC00000F1, "image") and both(from_image, 2, limit=8) == (0xC0000005, "image")
    run, place = start(process), CONTEXT + 0xFF8  # the list is half as long, so it still fits here
    run.write(place, struct.pack("<2I", EVENT, OTHER))
    assert [ask(run, "NtWaitForMultipleObjects" + bits, 2, place, 1, 0, SECOND).status for bits in ("32", "")] == [TIMEOUT, 0xC0000005]


def test_a_wait_without_an_end_assumes_that_another_thread_helps(process):
    run = start(process)
    automatic, manual, semaphore = make(run, "Event", 1, 0), make(run, "Event", 0, 0), make(run, "Semaphore", 0, 5)
    for handle, after in ((automatic, QUIET), (manual, SIGNALED), (semaphore, QUIET), (EVENT, QUIET)):
        reply = ask(run, "NtWaitForSingleObject", handle)
        assert (reply.status, reply.basis, reply.detail) == (0, "assumed", "infinite")
        assert look(run, handle) == after
    assert ask(run, "NtWaitForMultipleObjects", *handles(run, EVENT, automatic), 1).status == 0
    assert ask(run, "NtReleaseSemaphore", semaphore, 1, OUT).status == 0 and number(run, size=4) == 0
    assert look(run, semaphore) == SIGNALED
    # The answers now rest on what was assumed
    assert ask(run, "NtResetEvent", manual, OUT).basis == "assumed" and number(run, size=4) == 1
    forced = ask(run, "NtWaitForSingleObject", EVENT, 0, SECOND, choice="object signaled")
    assert (forced.status, forced.basis) == (0, "forced")


def test_nothing_is_known_about_an_object_that_was_there_before(process):
    page = attributes(CONTEXT, "\\BaseNamedObjects\\one")
    run = start(process, page)
    assert ask(run, "NtCreateMutant", OUT, 0x1F0001, CONTEXT, 0, choice="mutant already exists").status == 0x40000000
    first = number(run)
    assert ask(run, "NtOpenMutant", OUT, 0x1F0001, CONTEXT).status == 0
    second = number(run)
    assert look(run, first) == QUIET
    ask(run, "NtWaitForSingleObject", first)
    assert look(run, second) == SIGNALED and ask(run, "NtReleaseMutant", second).basis == "assumed"


def test_a_name_outlives_its_object_but_the_state_does_not(process):
    run = start(process, attributes(CONTEXT, "\\BaseNamedObjects\\one"))
    ask(run, "NtClose", make(run, "Event", 0, 1, name=CONTEXT))
    ask(run, "NtCreateEvent", OUT, 0x1F0003, CONTEXT, 0, 0)
    assert look(run, number(run)) == QUIET


def test_to_yield_changes_nothing(process):
    reply = ask(start(process), "NtYieldExecution")
    assert (reply.status, reply.basis) == (0x40000024, "assumed")


def copied(run, handle, access=0, options=0, target=TOP - 1):
    assert ask(run, "NtDuplicateObject", TOP - 1, handle, target, OUT, access, 0, options).status == 0
    return number(run)


def opened(run):
    ask(run, "NtCreateFile", OUT, 0, CONTEXT, CONTEXT + 0x900, 0, 0, 0, 2)
    return number(run)


def test_generic_rights_of_a_copy_depend_on_the_object(process):
    run = start(process, attributes(CONTEXT, "\\??\\C:\\a"))
    file = opened(run)
    for access in (1 << 31, 1 << 30, 3 << 30):  # for a file these include SYNCHRONIZE, for an event they do not
        assert look(run, copied(run, file, access)) == QUIET
        assert look(run, copied(run, make(run, "Event", 0, 1), access)) == (0xC0000022, "image")
    assert look(run, copied(run, file, 1)) == (0xC0000022, "image")


def test_a_copy_of_a_socket_goes_on_where_the_original_was(process):
    page = attributes(CONTEXT, "\\Device\\Afd").ljust(0x200, b"\0") + struct.pack("<QQI4xQ", CONTEXT + 0x210, 1, 4, CONTEXT + 0xA00)
    run = start(engine.Process(process.source, b"a reply in parts"), page)
    receive = lambda handle: ask(run, "NtDeviceIoControlFile", handle, 0, 0, 0, CONTEXT + 0x900, 0x12017, CONTEXT + 0x200, 24).position  # noqa: E731
    for handle in (0x50, opened(run) + 1):  # one of the image, and one of the trace by another number
        assert [receive(handle), receive(copied(run, handle, options=2)), receive(handle)] == [0, 4, 8]


@pytest.mark.parametrize("bits", (1, 2, 3))
def test_the_two_lowest_bits_of_a_handle_do_not_count(process, bits):
    run = start(process, attributes(CONTEXT, "\\??\\C:\\a"))
    file = opened(run)  # the first handle, 0x70000
    copied(run, file, options=2)
    kept = copied(run, file + bits, options=2)
    ask(run, "NtClose", file)
    assert look(run, kept) == QUIET and look(run, file) == (0xC0000008, "image")
    event = make(run, "Event", 0, 0)
    second = copied(run, event + bits, options=2)
    ask(run, "NtClose", event + bits)
    assert [ask(run, "NtSetEvent", handle).status for handle in (event, event + bits, second)] == [0xC0000008, 0xC0000008, 0]
    third = copied(run, second + bits, options=3)
    assert ask(run, "NtSetEvent", second).status == 0xC0000008 and look(run, third) == (0, "image")


@pytest.mark.parametrize("target", (0, EVENT))  # no process, another process
def test_a_copy_that_goes_elsewhere_can_close_the_original(process, target):
    run = start(process)
    event = make(run, "Event", 0, 1)
    ask(run, "NtDuplicateObject", EVENT, event, TOP - 1, OUT, 0, 0, 1)  # a handle of another process that has this number
    copied(run, event, options=2, target=target)
    assert look(run, event) == (0, "image")
    copied(run, event, options=3, target=target)
    assert look(run, event) == (0xC0000008, "image")


def test_a_value_that_is_not_in_the_image_is_unknown_and_not_wrong(process):
    run, lost = start(process), engine.poison(14)  # some threads come without r12 to r15
    assert look(run, lost) == QUIET
    reply = ask(run, "NtSetEvent", lost, lost + 8)
    assert (reply.status, reply.basis) == SIGNALED == look(run, lost)
    assert ask(run, "NtCreateEvent", lost + 8, 0x1F0003).status == 0
    assert ask(run, "NtWaitForMultipleObjects", 2, lost, 1, 0, SECOND).status == TIMEOUT
    for kind, change, more in (("Mutant", "NtReleaseMutant", (lost,)), ("Event", "NtSetEvent", (1, lost))):  # owned? set?
        reply = ask(run, change, make(run, kind, *more), OUT)
        assert (reply.status, reply.basis) == (0, "assumed")


SET = CONTEXT + 0x600  # what NtSetTimerEx is told
MS, FOREVER = 10_000, (1 << 63) - 1


def set_timer(run, timer, due, routine=0, context=0, wakes=0, period=0, late=0, previous=0):
    run.write(SET, struct.pack("<q3Q2IQ", due, routine, context, wakes, period, late, previous))
    return ask(run, "NtSetTimerEx", timer, 0, SET, 48)


def wait_for(run, *values, kind=1, limit=None, choice=None):
    """The answer, how many milliseconds went by, and what is asked."""
    run.write(CONTEXT + 0x700, struct.pack("<q", limit or 0))
    args = [*handles(run, *values), kind, 0, CONTEXT + 0x700 if limit else 0]
    asked = kernel.alternatives(kernel.Call("NtWaitForMultipleObjects", run, args + [0] * 7))
    before = run.clock()
    reply = ask(run, "NtWaitForMultipleObjects", *args, choice=choice)
    return reply.status, reply.basis, (run.clock() - before) / MS, asked


ASKED = ("object signaled",)


def test_a_wait_ends_when_the_timer_goes_off(process):
    run = start(process)
    timer = make(run, "Timer", 1)
    assert set_timer(run, timer, -5000 * MS).basis == "image"
    assert ask(run, "NtWaitForSingleObject", timer, 0, SECOND).detail == "1000 ms"  # the first of five
    reply = ask(run, "NtWaitForSingleObject", timer)
    assert (reply.status, reply.basis, reply.detail) == (0, "image", "infinite, timer after 4000 ms")
    assert look(run, timer) == QUIET  # the wait has cleared it
    for limit, answer in ((-300 * MS, (0, "image", 300, ())), (-299 * MS, (TIMEOUT, "assumed", 299, ASKED)), (FOREVER, (0, "image", 300, ()))):
        set_timer(run, timer, -300 * MS)
        assert wait_for(run, timer, limit=limit) == answer
    set_timer(run, timer, -1, period=1000)
    assert [wait_for(run, timer, limit=-1001 * MS)[2] for _ in range(3)] == [0.0001, 1000, 1000]
    ask(run, "NtCancelTimer", timer)
    assert wait_for(run, timer) == (0, "assumed", 0, ())  # another thread has to set it


def test_a_time_can_be_that_of_the_clock(process):
    run = start(process)
    timer, now = make(run, "Timer", 0), run.clock()
    for name, after in (("NtSetTimer", 3000), ("NtDelayExecution", 7000)):
        run.write(SET, struct.pack("<q", now + after * MS))
        args = (timer, SET) if name == "NtSetTimer" else (0, SET)
        shown = {"NtSetTimer": "in 3000 ms", "NtDelayExecution": "4000 ms (skipped)"}[name]
        assert ask(run, name, *args).detail == shown
        assert ask(run, "NtWaitForSingleObject", timer).basis == "image"
        assert run.clock() == now + after * MS
    assert ask(run, "NtDelayExecution", 0, SET).status == 0 and run.clock() == now + 7000 * MS  # that is over
    assert wait_for(run, EVENT, limit=now + 9000 * MS) == (TIMEOUT, "assumed", 2000, ASKED)
    assert wait_for(run, EVENT, limit=now) == (TIMEOUT, "assumed", 0, ASKED)


def test_a_timer_and_what_only_another_thread_can_signal(process):
    run = start(process)
    timer = make(run, "Timer", 0)
    again = lambda: set_timer(run, timer, -40 * MS)  # noqa: E731
    again()
    assert wait_for(run, EVENT, timer, limit=-39 * MS) == (TIMEOUT, "assumed", 39, ASKED)
    for limit in (None, -40 * MS):
        again()
        assert wait_for(run, EVENT, timer, limit=limit) == (1, "assumed", 40, ASKED)
        again()
        assert wait_for(run, timer, EVENT, limit=limit, choice=ASKED[0]) == (1, "forced", 0, ASKED)
        assert wait_for(run, timer) == (0, "image", 40, ())  # it was still set
    again()
    assert wait_for(run, make(run, "Event", 0, 0), timer) == (1, "assumed", 40, ASKED)
    again()
    assert wait_for(run, timer, EVENT, kind=0, limit=-60 * MS) == (TIMEOUT, "assumed", 60, ASKED)
    again()
    assert wait_for(run, timer, EVENT, kind=0) == (0, "assumed", 40, ())  # both, so not before the timer
    again()
    assert wait_for(run, timer, EVENT, kind=0, limit=-60 * MS, choice=ASKED[0]) == (0, "forced", 40, ASKED)
    again()
    assert wait_for(run, timer, EVENT, kind=0, limit=-39 * MS, choice=ASKED[0]) == (0, "forced", 0, ASKED)


def test_a_timer_that_the_trace_did_not_make(process):
    run = start(process)
    assert look(run, TIMER) == QUIET
    run.write(OUT, b"\xff" * 4)
    reply = ask(run, "NtCancelTimer", TIMER, OUT)
    assert (reply.status, reply.basis, reply.target, run.read(OUT, 4)) == (0, "assumed", "<handle 0x54>", b"\0\xff\xff\xff")
    assert set_timer(run, TIMER + 1, -500 * MS).basis == "assumed"  # the two lowest bits do not count
    assert look(run, EVENT) == QUIET
    assert look(run, TIMER) == SIGNALED and look(run, TIMER) == QUIET  # the wait may have cleared it
    set_timer(run, TIMER, -500 * MS)
    copy = copied(run, TIMER, options=2)
    assert wait_for(run, copy) == (0, "assumed", 500, ())
    set_timer(run, copy, 0)
    assert ask(run, "NtCancelTimer", TIMER, OUT).status == 0 and run.read(OUT, 1) == b"\1"


def test_a_timer_that_others_can_open_is_not_known_for_sure(process):
    run = start(process, attributes(CONTEXT, "\\BaseNamedObjects\\one"))
    timer = make(run, "Timer", 0, name=CONTEXT)
    assert set_timer(run, timer, 0).basis == ask(run, "NtCancelTimer", timer).basis == "assumed"
    assert look(run, timer) == SIGNALED
    reply = ask(run, "NtCreateTimer", OUT, 2, CONTEXT)
    assert (reply.status, reply.basis, reply.target) == (0x40000000, "assumed", "\\BaseNamedObjects\\one")
    assert ask(run, "NtCancelTimer", number(run)).status == 0 and ask(run, "NtCreateEvent", OUT, 2, CONTEXT).status
    assert ask(run, "NtOpenTimer", OUT, 2, CONTEXT).basis == "unmodelled"
    run = start(process, attributes(CONTEXT, "\\BaseNamedObjects\\one"))
    make(run, "Event", 0, 0, name=CONTEXT)
    after = run.world.next_handle
    reply = ask(run, "NtCreateTimer", OUT, 2, CONTEXT)
    assert (reply.status, reply.basis, run.world.next_handle) == (0xC0000035, "assumed", after)


def test_timers_without_a_name_are_not_the_same(process):
    run = start(process)
    first, second = make(run, "Timer", 0), make(run, "Timer", 0)
    set_timer(run, first, 0)
    assert [look(run, first), look(run, second)] == [(0, "image"), QUIET]
    branch = engine.Engine(process, run.snapshot())
    set_timer(branch, copied(branch, second, options=2), 0)
    assert [look(branch, second), look(run, second)] == [(0, "image"), QUIET]
    ask(run, "NtClose", first)
    third = make(run, "Timer", 0)
    assert ask(run, "NtCreateTimer", CONTEXT + 0xFF8, 2).status == 0  # there is just enough room
    assert [look(run, first), look(run, third)] == [(0xC0000008, "image"), QUIET]
    names = [ask(run, "NtCancelTimer", timer).target for timer in (second, third)]
    assert names == ["<timer 2>", "<timer 3>"]
    copy = copied(run, second, options=2)
    set_timer(run, copy, -5 * MS)
    ask(run, "NtClose", second)
    assert ask(run, "NtCancelTimer", second + 1).basis == set_timer(run, second + 1, 0).basis == "assumed"  # whose handle is it?
    assert wait_for(run, copy) == (0, "image", 5, ())  # not that of the copy


def test_a_timer_that_may_be_late_goes_off_as_early_as_it_can(process):
    run = start(process)
    timer = make(run, "Timer", 0)
    reply = set_timer(run, timer, -200 * MS, late=50)
    assert (reply.status, reply.basis, reply.detail) == (0, "assumed", "in 200 ms, up to 50 ms late")
    assert wait_for(run, timer) == (0, "assumed", 200, ())


def test_what_a_timer_is_to_start_is_told_but_does_not_run(process):
    run, base = start(process), CONTEXT + 0x900
    timer, runs_next = make(run, "Timer", 0), process.source.ntdll["NtContinue"]
    run.write(base + 0x30, struct.pack("<I", 0x100001))
    run.write(base + 0xF8, struct.pack("<Q", INJECTED))
    reply = set_timer(run, timer, -200 * MS, runs_next, base, period=1000)
    assert (reply.status, reply.basis) == (0xC0000002, "unmodelled")
    assert reply.detail.startswith("in 200 ms, every 1000 ms, then ntdll.dll!NtContinue(") and f"rip={INJECTED:#x}" in reply.detail
    assert set_timer(run, timer, -200 * MS, wakes=1).detail == "in 200 ms, wakes the computer"
    assert look(run, timer) == QUIET  # it is not set
    assert set_timer(run, TOP - 1, 0).basis == "unmodelled"


def test_a_time_that_is_too_far_away_is_no_time_at_all(process):
    run = start(process)
    timer = make(run, "Timer", 0)
    assert set_timer(run, timer, FOREVER).status == 0
    assert wait_for(run, timer, EVENT) == (0, "assumed", 0, ())
    for limit in (FOREVER, -FOREVER - 1, -(1 << 62)):
        assert wait_for(run, OTHER, limit=limit) == (0, "assumed", 0, ())


def test_a_time_that_is_not_in_the_image_is_not_made_up(process):
    run, lost = start(process), engine.poison(14)
    timer = make(run, "Timer", 0)
    paged_out = process.source.kernel32["PagedOut"]
    for reply in (set_timer(run, timer, lost), ask(run, "NtSetTimer", timer, lost), ask(run, "NtSetTimerEx", timer, 0, paged_out, 48)):
        assert (reply.status, reply.basis) == (0xC0000002, "unmodelled")
    assert look(run, timer) == QUIET
    for reply in (set_timer(run, timer, 0, previous=lost), ask(run, "NtCancelTimer", timer, lost), set_timer(run, lost, 0), ask(run, "NtCancelTimer", lost)):
        assert (reply.status, reply.basis) == SIGNALED
    assert look(run, timer) == (0, "image") and look(run, lost) == SIGNALED
    run.write(SET, struct.pack("<Q", lost))
    before = run.clock()
    assert ask(run, "NtDelayExecution", 0, SET).status == 0 and run.clock() == before
    set_timer(run, timer, -1)
    assert wait_for(run, timer, limit=lost) == wait_for(run, OTHER, limit=lost) == (TIMEOUT, "assumed", 0, ASKED)


MESSAGES = ("timer message arrives", "key press arrives", "program is told to quit")
FOR_ANYTHING = "thread waits for an object or a window message"


def wait_too(run, *values, limit=0xFFFFFFFF, mask=0x4FF, flags=0, choice=None):
    """The answer of a wait that window messages end as well, how many milliseconds went by, and what is asked."""
    args = [*handles(run, *values), limit, mask, flags]
    asked = kernel.alternatives(kernel.Call("NtUserMsgWaitForMultipleObjectsEx", run, args + [0] * 7))
    before = run.clock()
    reply = ask(run, "NtUserMsgWaitForMultipleObjectsEx", *args, choice=choice)
    assert (reply.status == 0x103) == bool(reply.stop) and reply.target in (f"{len(values)} objects" if values else "", "current thread")
    return reply.stop or reply.status, reply.basis, (run.clock() - before) / MS, asked


def test_a_wait_for_messages_too_looks_at_its_objects(process):
    run = start(process)
    event, timer = make(run, "Event", 1, 1), make(run, "Timer", 1)
    assert wait_too(run, EVENT, event) == (1, "assumed", 0, ())  # it was set, and the wait clears it
    assert wait_too(run, EVENT, event) == (FOR_ANYTHING, "assumed", 0, (*MESSAGES, *ASKED))
    assert wait_too(run) == ("thread waits for a window message", "assumed", 0, MESSAGES)
    assert wait_too(run, event, limit=30) == (TIMEOUT, "assumed", 30, (*MESSAGES, *ASKED))
    assert wait_too(run, limit=30) == (TIMEOUT, "assumed", 30, MESSAGES)
    for limit, answer in ((39, (TIMEOUT, "assumed", 39)), (40, (1, "assumed", 40)), (0xFFFFFFFF, (1, "assumed", 40))):
        set_timer(run, timer, -40 * MS)
        assert wait_too(run, EVENT, timer, limit=limit) == (*answer, (*MESSAGES, *ASKED))
        set_timer(run, timer, -40 * MS)
        assert wait_too(run, timer, limit=limit) == (0 if answer[0] == 1 else TIMEOUT, *answer[1:], MESSAGES)  # nobody else sets it
        set_timer(run, timer, -40 * MS)
        assert wait_too(run, timer, EVENT, limit=limit, choice=ASKED[0]) == (1, "forced", 0, (*MESSAGES, *ASKED))
        assert wait_for(run, timer) == (0, "image", 40, ())  # it still goes off
    set_timer(run, timer, -40 * MS)
    run.write(CONTEXT + 0x400, struct.pack("<2Q", EVENT, timer))
    assert ask(run, "NtUserMsgWaitForMultipleObjectsEx", 2, CONTEXT + 0x400, 50, 0x4FF).detail == "50 ms, timer after 40 ms"
    for bad in ((0,), (EVENT, 1 << 40)):
        assert wait_too(run, *bad) == (0xC0000002, "unmodelled", 0, ())
    assert ask(run, "NtUserMsgWaitForMultipleObjectsEx", 2, 0x123, 0, 0x4FF).basis == "unmodelled"
    paged_out = kernel.Call("NtUserMsgWaitForMultipleObjectsEx", run, [2, process.source.kernel32["PagedOut"], 0xFFFFFFFF, 0x4FF] + [0] * 8)
    assert (kernel.alternatives(paged_out), kernel.answer(paged_out).stop) == ((*MESSAGES, *ASKED), FOR_ANYTHING)
    event = make(run, "Event", 0, 1)
    for flags in (1, 8, 16):
        assert wait_too(run, event, flags=flags) == (0xC0000002, "unmodelled", 0, ())
    assert [wait_too(run, *[event] * count)[:2] for count in (63, 64)] == [(0, "assumed"), (0xC0000002, "unmodelled")]


def test_a_message_that_the_thread_has_not_seen_ends_waits(process):
    run, missing = start(process), 0x123
    timer_message, _, quits = MESSAGES
    wait = lambda **more: wait_too(run, EVENT, limit=0, **more)[:2]  # noqa: E731
    other = lambda flags=0, low=0: ask(run, "NtUserPeekMessage", OUT, 0, low, low, flags).status  # noqa: E731
    assert wait(choice=timer_message) == (1, "forced")
    assert [wait_too(run, EVENT) for _ in range(2)] == [(1, "assumed", 0, ())] * 2  # it is still there, and still new
    assert ask(run, "NtUserMsgWaitForMultipleObjectsEx", 1, missing, 0, 0x4FF).status == 1  # and comes before all else
    assert wait(mask=0x40) == wait(mask=0x10) == (TIMEOUT, "assumed") and wait(mask=8) == wait(mask=0x100) == (1, "assumed")
    assert other(low=0x200) == 0  # it asks for others, but it has looked
    assert wait() == (TIMEOUT, "assumed") and wait(flags=4) == (1, "assumed")
    assert other() == 1 and number(run, OUT + 8, 4) == 0x113 and wait(flags=4) == (1, "assumed")
    ask(run, "NtWaitForSingleObject", EVENT)  # what is remembered about this wait is something else
    assert other(flags=1) == 1 and number(run, OUT + 8, 4) == 0x113 and other() == 0 and wait(flags=4) == (TIMEOUT, "assumed")
    assert wait(choice=quits) == (1, "forced")
    calls = [kernel.Call("NtUserWaitMessage", run, [0] * 12) for _ in range(2)]
    assert [(kernel.alternatives(c), kernel.answer(c).status) for c in calls] == [((), 1), (MESSAGES, 0x103)]
    assert ask(run, "NtUserGetMessage", OUT).status == 0 and number(run, OUT + 8, 4) == 0x12
    assert wait(choice=timer_message) == (1, "forced")
    keys = [OUT, 0, 0x100, 0x109]  # it asks for keys, but it has looked, so the timer message is not new any more
    assert MESSAGES[1] in kernel.alternatives(kernel.Call("NtUserGetMessage", run, keys + [0] * 8))
    assert ask(run, "NtUserGetMessage", *keys, choice=MESSAGES[1]).status == 1 and wait() == (TIMEOUT, "assumed")


def test_the_wish_to_quit_comes_up_after_all_other_messages(process):
    run = start(process)
    timer_message, _, quits = MESSAGES
    wait = lambda **more: wait_too(run, EVENT, limit=0, **more)[:2]  # noqa: E731

    def take(name="NtUserPeekMessage", low=0, flags=1, window=0):
        """What the call gives: its result, the number of the message and wParam.  And how many others it asks for."""
        run.write(OUT, bytes(48))
        c = kernel.Call(name, run, [OUT, window, low, low, flags] + [0] * 7)
        asked = kernel.alternatives(c)
        return kernel.answer(c).status, number(run, OUT + 8, 4), number(run, OUT + 16), len(asked)

    for code in (5, 7):  # the second one replaces the first
        reply = ask(run, "NtUserPostQuitMessage", code)
        assert (reply.status, reply.basis, reply.detail) == (1, "image", f"exit code {code:#x}")
    assert wait_too(run, EVENT) == wait_too(run, EVENT) == (1, "assumed", 0, ())  # new until the thread looks
    assert wait(mask=0x40) == (TIMEOUT, "assumed") and wait(mask=8) == wait(mask=0x100) == (1, "assumed")
    assert take(low=0x200, flags=0, window=0x20020) == (1, 0x12, 7, 0)  # no filter holds it back, and it stays
    assert wait() == (TIMEOUT, "assumed") and wait(flags=4) == (1, "assumed")
    assert take(flags=0x400001) == (0, 0, 0, 0)  # only what was sent
    assert wait(choice=timer_message) == (1, "forced")
    # Held back by a message that is not asked for.  Then nobody can tell the thread to quit either
    assert (take(low=0x200), take(low=0x100), take(window=0x20020)) == ((0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2))
    assert take("NtUserGetMessage", low=0x200)[0] == 0x103
    assert take() == (1, 0x113, 1, 0) and take("NtUserGetMessage", low=0x200) == (0, 0x12, 7, 0)
    assert take() == (0, 0, 0, 3) and wait(flags=4) == (TIMEOUT, "assumed")
    # One that the thread has seen, and then a new one: the wait ends, and only once
    assert wait(choice=timer_message) == (1, "forced") and take(flags=0) == (1, 0x113, 1, 0) and wait() == (TIMEOUT, "assumed")
    assert take(low=0x200) == (0, 0, 0, 0)
    ask(run, "NtUserPostQuitMessage", 0)
    assert wait() == (1, "assumed")
    calls = [kernel.Call("NtUserWaitMessage", run, [0] * 12) for _ in range(2)]
    assert [(kernel.alternatives(c), kernel.answer(c).status) for c in calls] == [((), 1), (MESSAGES, 0x103)]
    assert [take(), take(), take()] == [(1, 0x113, 1, 0), (1, 0x12, 0, 0), (0, 0, 0, 3)]
    assert wait(choice=quits) == (1, "forced") and take() == (1, 0x12, 0, 0)
    for brought in MESSAGES:  # one that comes up in the moment in which the thread looks is not new after that
        assert ask(run, "NtUserPeekMessage", OUT, choice=brought).status == 1 and wait() == (TIMEOUT, "assumed")
        assert take()[0] == 1
    assert wait(choice=timer_message) == (1, "forced")
    ask(run, "NtUserPostQuitMessage", 0)
    assert [ask(run, "NtUserWaitMessage").status for _ in range(2)] == [1, 0x103]  # the first one sees both


def test_a_queued_function_runs_only_in_a_wait_that_allows_it(process):
    run = start(process)
    assert ask(run, "NtQueueApcThread", TOP - 2, INJECTED).status == 0
    for values in ((), (EVENT,)):
        assert wait_too(run, *values, limit=0)[0] == TIMEOUT
        assert wait_too(run, *values, limit=0, flags=2) == (0xC0000002, "unmodelled", 0, MESSAGES)
