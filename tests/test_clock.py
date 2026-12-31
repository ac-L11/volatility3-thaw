"""Loops that read the clock again and again: the time they wait for is skipped, and nothing else is."""
import struct
import types

import pytest
from fakewin import CONTEXT, INJECTED, STACK, STACK_SIZE, TIME, FakeProcess, asm, count_pages
from thawcore import engine, explore

GHZ = 3
BOTH = pytest.mark.parametrize("low", [False, True], ids=["64bit", "32bit"])
# From a malware image: runs until the lower half of the clock is not above the upper half
MALWARE = """
    rdtsc
    mov edx, eax
    again: rdtsc
    sub eax, edx
    ja again
    int3
"""


def begin(code, low=False, blocks=20_000, prepare=None, **options):
    source = FakeProcess(asm(("bits 32\n" if low else "") + code))
    source.wow64 = low
    if prepare:
        prepare(source)
    state = engine.State(source.start(), last_unbacked=INJECTED, low=low)
    return engine.Engine(engine.Process(source), state, engine.Limits(blocks=blocks), **options)


def spins(run):
    return [event for event in run.events if event.kind == "clock"]


def seconds(run):
    """What the line in the output says."""
    (event,) = spins(run)
    assert (event.basis, event.result, event.target, event.origin) == ("assumed", "", "", "")
    head, _, tail = event.detail.partition(", ")
    assert head == "spins on the clock" and tail.endswith(" s skipped")
    return float(tail.split()[0])


def wait(ticks, body="pause", read="rdtsc", name="again"):
    """Wait until so many ticks are over, with a comparison like that of a compiler for 32-bit programs."""
    return f"""
    {read}
    mov esi, eax
    mov edi, edx
    {name}: {body}
    {read}
    sub eax, esi
    sbb edx, edi
    cmp edx, {ticks >> 32:#x}
    jb {name}
    ja {name}_over
    cmp eax, {ticks & 0xFFFFFFFF:#x}
    jb {name}
    {name}_over:
    """


@BOTH
def test_loop_of_the_malware(low):
    run = begin(MALWARE, low).run()
    assert run.stop == f"exception: breakpoint (at {INJECTED + 11:#x})"
    assert (spins(run)[0].name, spins(run)[0].caller) == ("rdtsc", f"{INJECTED + 4:#x}")
    ticks = TIME * 100 * GHZ & (1 << 64) - 1
    assert ticks & 0xFFFFFFFF > ticks >> 32  # else it would end at once
    until = (1 << 32) - (ticks & 0xFFFFFFFF)
    assert seconds(run) == pytest.approx(until / GHZ / 1e9, abs=0.001) and run.blocks < 5000


@BOTH
def test_only_the_trace_itself_keeps_its_memory(low, monkeypatch):
    counts = count_pages(monkeypatch)
    run = begin(MALWARE, low).run()
    assert spins(run) and max(counts) > counts[-1] == len(run._mapped)


@BOTH
def test_loop_that_waits_for_the_start_of_the_lower_half(low):
    """The upper half is so small that no other time is good enough."""
    start = ((5000 << 32) + (1 << 31)) // 300 + 1

    def prepare(source):
        page = bytearray(source.data[engine.SHARED_DATA])
        struct.pack_into("<QI", page, 0x14, start, start >> 32)
        source.data[engine.SHARED_DATA] = bytes(page)

    run = begin(MALWARE, low, prepare=prepare).run()
    assert "breakpoint" in run.stop and seconds(run) < (1 << 32) / GHZ / 1e9
    assert run.ticks() >> 32 == (start * 300 >> 32) + 1


@BOTH
@pytest.mark.parametrize("time", [0.001, 0.05, 1, 5, 60, 3600, 23 * 3600])
def test_wait_for_a_time(time, low):
    """All clocks go ahead together, by about as much as the program wants to wait."""
    run = begin(wait(int(time * GHZ * 1e9)) + "int3", low).run()
    assert "breakpoint" in run.stop
    passed = run.world.elapsed
    assert time * 0.95 < passed / 1e7 <= time * 1.04
    assert seconds(run) == round(passed / 1e7, 3)
    system, interrupt, count = (struct.unpack("<Q", run.read(engine.SHARED_DATA + at, 8))[0] for at in (0x14, 8, 0x320))
    assert (system, interrupt, count) == (TIME + passed, 10**10 + passed, passed // 156250)
    assert run.clock() == system and run.ticks() >= system * 100 * GHZ


BODIES = {
    "lock": f"pause\ncmp dword [{CONTEXT:#x}], 0\njne over",  # another thread would have to open it
    "stack": "push eax\npush edx\npop edx\npop eax",
    "long": "mov ecx, 300\npauses: pause\ndec ecx\njnz pauses",
    "clocks": "mov ebx, [0x7ffe0014]\nmov ecx, [0x7ffe0320]",
    "random": "mov ebp, eax\nand ebp, 0xff0000\nmov ecx, [esp+4]\nxor ebp, ecx",
    "again": "rdtsc\nmov ebp, eax\nrdtsc\nmov ebx, eax",
}


@pytest.mark.parametrize("body", BODIES)
def test_wait_that_does_nothing_useful(body):
    run = begin(wait(5 * GHZ * 10**9, BODIES[body]) + "over: int3", low=True, blocks=2_000_000).run()
    assert "breakpoint" in run.stop and 4.9 < seconds(run) < 5.2


@BOTH
def test_wait_with_a_useless_prefix(low):
    run = begin(wait(5 * GHZ * 10**9, read="db 0x66, 0xf3\nrdtsc") + "int3", low).run()
    assert "breakpoint" in run.stop and 4.9 < seconds(run) < 5.2 and spins(run)[0].name == "rdtsc"


@BOTH
def test_wait_that_draws_random_numbers_is_not_skipped(low):
    run = begin(wait(5 * GHZ * 10**9, "rdrand ebp") + "int3", low).run()
    assert run.stop == "instruction budget used up" and not spins(run)


@BOTH
def test_loop_that_goes_another_way_when_the_clock_stands_still(low):
    code = """
    xor ebx, ebx
    rdtsc
    mov esi, eax
    again: rdtsc
    cmp eax, ebx
    mov ebx, eax
    je same                      ; never, on a real processor
    sub eax, esi
    cmp eax, 3000000000
    jb again
    int3
    same: pause
    jmp again
    """
    run = begin(code, low).run()
    assert "breakpoint" in run.stop and 0.9 < seconds(run) < 1.1


@BOTH
@pytest.mark.parametrize("mask", [0xFFF, 0x3FFF, 0xFFFF])
def test_loop_that_only_one_exact_time_ends(mask, low):
    """The trace must read the very time at which the copy got out, not some ticks more."""
    for start in range(TIME, TIME + 64, 4):

        def prepare(source, start=start):
            page = bytearray(source.data[engine.SHARED_DATA])
            struct.pack_into("<QI", page, 0x14, start, start >> 32)
            source.data[engine.SHARED_DATA] = bytes(page)

        run = begin(f"again: rdtsc\ntest eax, {mask:#x}\njnz again\nint3", low, prepare=prepare).run()
        assert "breakpoint" in run.stop or not run.world.elapsed, (start, spins(run))


@BOTH
def test_function_that_reads_the_clock_for_several_callers(low):
    """The clock goes ahead once in a round.  Between the two calls the program would notice it."""
    code = """
    call now
    mov esi, eax
    again: call now
    mov ebx, eax
    call now
    mov ebp, eax
    sub eax, ebx
    cmp eax, 3000000             ; a millisecond
    ja noticed
    sub ebp, esi
    cmp ebp, 3000000000
    jb again
    int3
    noticed: ud2
    now: rdtsc
    ret
    """
    run = begin(code, low).run()
    assert "breakpoint" in run.stop and 0.9 < seconds(run) < 1.1


def test_rdtscp_and_code_of_a_module():
    def prepare(source):
        source.modules.append(engine.Module(INJECTED, 0x1000, "app.exe"))

    run = begin(wait(GHZ * 10**9, read="rdtscp") + "int3", prepare=prepare).run()
    assert 0.9 < seconds(run) < 1.1
    assert (spins(run)[0].name, spins(run)[0].caller) == ("rdtscp", "app.exe+0x9")


@BOTH
def test_short_wait_just_runs(low):
    run = begin(wait(20_000) + "int3", low).run()
    assert "breakpoint" in run.stop and not spins(run) and not run.world.elapsed


@BOTH
def test_several_waits_in_a_row_are_one_line(low):
    waits = "".join(wait(GHZ * 10**9, name=f"wait{i}") for i in range(3))
    assert len(spins(begin(waits + "int3", low).run())) == 3  # at three places
    code = f"push 5\nnext: {wait(GHZ * 10**9)}\ndec dword [{'esp' if low else 'rsp'}]\njnz next\nint3"
    run = begin(code, low, blocks=100_000).run()
    assert "breakpoint" in run.stop and 4.9 < seconds(run) < 5.3


WORK = {
    "counter": "inc ebp",
    "counter in memory": f"inc dword [{CONTEXT + 8:#x}]",
    "data": f"mov ecx, [{CONTEXT + 8:#x}]\nand ecx, 0x7ff\nadd [ecx+{CONTEXT + 0x100:#x}], ecx\ninc dword [{CONTEXT + 8:#x}]",
    "random numbers": f"imul ebp, eax\nadd ebp, 12345\nadd [{CONTEXT + 12:#x}], ebp",
}


@BOTH
@pytest.mark.parametrize("work", WORK)
def test_loop_that_does_something_goes_on_as_before(work, low):
    """Whether it has enough time to finish is not for the trace to decide."""
    count = f"mov ebx, 5000\nagain: {WORK[work]}\nrdtsc\ndec ebx\njnz again\nint3"
    run = begin(count, low).run()
    assert "breakpoint" in run.stop and not spins(run) and not run.world.elapsed
    run = begin(wait(GHZ * 10**9, WORK[work]) + "int3", low).run()
    assert run.stop == "instruction budget used up" and not spins(run) and not run.world.elapsed


@BOTH
def test_wait_for_something_else(low):
    """No time ends this loop, so none is skipped."""
    run = begin(f"again: rdtsc\npause\ncmp dword [{CONTEXT:#x}], 0\nje again\nint3", low).run()
    assert run.stop == "instruction budget used up" and not spins(run) and not run.world.elapsed
    run = begin(wait(2 * 86400 * GHZ * 10**9) + "int3", low).run()  # two days
    assert run.stop == "instruction budget used up" and not spins(run) and not run.world.elapsed


@BOTH
def test_clock_never_stands_still(low):
    """That would be easy to notice, and a program could divide by the difference."""
    code = """
    mov ebp, 5000
    again: rdtsc
    mov ecx, eax
    rdtsc
    sub eax, ecx
    jbe wrong
    dec ebp
    jnz again
    int3
    wrong: ud2
    """
    assert "breakpoint" in begin(code, low, blocks=100_000).run().stop


class Slow(engine.Probe):
    """A copy of a trace with so many pages that it takes 15 seconds."""

    made, now = 0, 0.0

    def __init__(self, *arguments):
        super().__init__(*arguments)
        Slow.made, Slow.now = Slow.made + 1, Slow.now + 15


@pytest.fixture
def slow(monkeypatch):
    monkeypatch.setattr(Slow, "made", 0)
    monkeypatch.setattr(Slow, "now", 0.0)
    monkeypatch.setattr(engine, "Probe", Slow)
    monkeypatch.setattr(engine, "time", types.SimpleNamespace(monotonic=lambda: Slow.now))
    return Slow


def test_to_look_at_a_loop_does_not_end_the_trace(slow):
    """The trace has 20 seconds, and as many again go into copies at most, plus the end of the last one."""
    run = begin("mov ebp, 9000\nagain: rdtsc\ndec ebp\njnz again\nint3").run()
    assert "breakpoint" in run.stop and slow.made == 2


def test_loop_with_calls_is_not_looked_at(slow):
    call = f"mov rax, {FakeProcess(b'').kernel32['Ticks']:#x}\ncall rax"
    run = begin(f"sub rsp, 0x28\nmov ebp, 1500\nagain: rdtsc\n{call}\ndec ebp\njnz again\nint3").run()
    assert "breakpoint" in run.stop and slow.made == 0


def waits_and_calls(number, times):
    return f"mov r12d, {times}\nnext: {wait(GHZ * 10**9)}\nmov eax, {number}\nsyscall\ndec r12d\njnz next\nint3"


def test_waits_between_calls():
    """The same call over and over is still a loop, and the waits do not count as something new."""
    number = FakeProcess(b"\xc3").numbers["NtYieldExecution"]
    run = begin(waits_and_calls(number, 100), blocks=100_000).run()
    assert run.stop == "loop: same call 4 times"
    names = [event.name for event in run.events[:-1]]
    assert names == ["rdtsc", "NtYieldExecution"] * (len(names) // 2) and len(names) <= 10
    assert len({event.key() for event in run.events[:-1]}) == 2


def test_branch_sees_the_same_time():
    """A what-if branch that begins before a wait goes through it like the trace that it comes from."""
    numbers = FakeProcess(b"\xc3").numbers
    code = f"""
    sub rsp, 0x58
    mov r10d, 0x41               ; the letter A
    mov eax, {numbers['NtUserGetAsyncKeyState']}
    syscall
    {wait(GHZ * 10**9)}
    lea r10, [rsp+0x40]
    mov eax, {numbers['NtQuerySystemTime']}
    syscall
    mov rbx, [rsp+0x40]
    int3
    """
    source = FakeProcess(asm(code))
    base, branch = explore.explore(engine.Process(source), engine.State(source.start(), last_unbacked=INJECTED), 3)
    assert base.stop == branch.stop and "breakpoint" in base.stop
    assert [event.name for event in base.events[:-1]] == ["NtUserGetAsyncKeyState", "rdtsc", "NtQuerySystemTime"]
    assert base.events[1:] == branch.events[1:] and 0.9 < float(base.events[1].detail.split()[4]) < 1.1


@BOTH
@pytest.mark.parametrize("read, number", [("rdtsc", 7), ("rdtscp", 0)])
def test_other_registers_stay_as_they_are(read, number, low):
    """rdtscp puts the number of the processor into ecx, rdtsc does not."""
    body = "mov ecx, 7\npush ecx\npop ebx" if low else "mov ecx, 7\npush rcx\npop rbx"
    for ticks in (0, GHZ * 10**9):
        run = begin(wait(ticks, body, read) + "int3", low).run()
        assert "breakpoint" in run.stop and (run.reg("rcx"), run.reg("rbx")) == (number, 7)
        assert run.reg("rsp") == STACK + STACK_SIZE - 0x1008 and not run.artifacts
