"""Functions that were in the queue of a thread (user APCs) when the image was taken."""
import json
import lzma

import fakewin
import make_image
import pytest
from fakewin import CONTEXT, INJECTED
from test_plugin import TABLES, changed_symbols, run
from test_process import threads
from test_suspended import every_table, images
from test_sync import OUT, SECOND, ask
from thawcore.nt import process
from thawcore.source import Module, Region

SOURCE = fakewin.FakeProcess(b"\xc3")
CLOSE, CONTINUE = SOURCE.ntdll["NtClose"], SOURCE.ntdll["NtContinue"]
TOP = 1 << 64
QUIET = [("NtTestAlert", "SUCCESS", "assumed", "-"), ("NtDelayExecution", "SUCCESS", "image", "1000 ms (skipped)"),
         ("NtWaitForSingleObject", "TIMEOUT", "assumed", "1000 ms"), ("NtWaitForMultipleObjects", "TIMEOUT", "assumed", "1000 ms"),
         ("NtUserMsgWaitForMultipleObjectsEx", "TIMEOUT", "assumed", "1 ms")]  # fmt: skip
OWN = f"{INJECTED:#x}(0x1, 0x2, 0x3)"
BROKEN = "something that cannot be read"


def stopped(text):
    """The answers if the thread would run this."""
    return [(name, "NOT_IMPLEMENTED", "unmodelled", f"would run {text}") for name, *_ in QUIET]


def answers(folder, isf, table=None, options=(), **queue):
    """What the calls of the thread are told, in two groups: before it queues a function itself, and after that."""
    image = make_image.make_alerts(isf, **queue)
    if table:
        isf, image = changed_symbols(folder, table, image)
    (base,) = run(folder, isf, image, "windows.thaw", "--tid", "5000", "--branches", "0", "--all-events", *options)
    rows = [(row["Call"], row["Result"], row["Basis"], row["Detail"]) for row in base["__children"]]
    at = rows.index(("NtQueueApcThread", "SUCCESS", "assumed", OWN))
    before, after = rows[at - 6 : at], rows[at + 1 : at + 7]
    assert before.pop() == after.pop() == QUIET[1]  # a wait that lets nothing run
    return before, after


@images
@every_table
def test_functions_that_were_queued_before_the_image(tmp_path, isf):
    """They run before the one that the thread queues later, so that one is not the answer."""
    before, after = answers(tmp_path, isf, functions=[(CONTINUE, CONTEXT, 0, 0), (INJECTED, TOP - 1, CLOSE, 7)])
    first = f"ntdll.dll!NtContinue({CONTEXT:#x}, 0x0, 0x0) rip=ntdll.dll!NtClose rcx=0x11 rdx=0x22 r8=0x33 r9=0x44"
    assert before == after == stopped(f"{first}; {INJECTED:#x}({TOP - 1:#x}, ntdll.dll!NtClose, 0x7)")


@images
@every_table
def test_nothing_was_queued_before_the_image(tmp_path, isf):
    assert answers(tmp_path, isf) == (QUIET, stopped(OWN))


@images
def test_queue_that_was_put_aside(tmp_path):
    """The thread was working in the memory of another process.  What is queued to it there is not for its program."""
    assert answers(tmp_path, TABLES[-1], functions=[(INJECTED, 4, 5, 6)], attached=True)[0] == stopped(f"{INJECTED:#x}(0x4, 0x5, 0x6)")


@images
def test_a_new_thread_has_nothing_in_its_queue(tmp_path):
    """The code runs from its beginning, on a thread that is only borrowed."""
    assert answers(tmp_path, TABLES[-1], options=["--fresh"], functions=[(INJECTED, 4, 5, 6)]) == (QUIET, stopped(OWN))


@images
@pytest.mark.parametrize("wow64", [False, True])
def test_function_of_a_32_bit_program(tmp_path, wow64):
    """Windows marks it, and only a 32-bit program has such ones."""
    marked = TOP - 4 * 0x1F0008
    shown = "0x1f0008" if wow64 else f"{marked:#x}"
    queue = [(marked, 1, 2, 3), (INJECTED, 4, 5, 6)]  # the 64-bit side can have some of its own
    assert answers(tmp_path, TABLES[-1], wow64=wow64, functions=queue)[0] == stopped(f"{shown}(0x1, 0x2, 0x3); {INJECTED:#x}(0x4, 0x5, 0x6)")


@images
@pytest.mark.parametrize("fields", [
    {"Inserted": 0}, {"ApcMode": 0}, {"Thread": 0xFFFFA00000001010}, {"ApcListEntry__Blink": 0xFFFFA00000001010},
])  # fmt: skip
def test_entry_that_is_damaged(tmp_path, fields):
    """What comes before it is still right."""
    queue = {"functions": [(INJECTED, 4, 5, 6), (INJECTED + 1, 7, 8, 9)], "wrong": (1, fields)}
    assert answers(tmp_path, TABLES[-1], **queue)[0] == stopped(f"{INJECTED:#x}(0x4, 0x5, 0x6); {BROKEN}")


@images
@pytest.mark.parametrize("target", [0, INJECTED + 0x10, 0xFFFF900000000010, "itself"])
def test_queue_that_leads_somewhere_else(tmp_path, target):
    queue = {"functions": [(INJECTED, 4, 5, 6)], "wrong": (0, {"ApcListEntry__Flink": target})}
    assert answers(tmp_path, TABLES[-1], **queue)[0] == stopped(f"{INJECTED:#x}(0x4, 0x5, 0x6); {BROKEN}")


@images
def test_long_queue(tmp_path):
    shown = [f"{INJECTED + index:#x}({index:#x}, 0x0, 0x0)" for index in range(17)]
    for count, text in ((16, "; ".join(shown[:16])), (17, "; ".join([*shown[:16], "more"]))):
        queue = [(INJECTED + index, index, 0, 0) for index in range(count)]
        assert answers(tmp_path / str(count), TABLES[-1], functions=queue)[0] == stopped(text)


@images
@pytest.mark.parametrize("name, field", [("_KAPC", ""), ("_KTHREAD", "ApcStateIndex")])
def test_symbols_that_lack_something(tmp_path, name, field):
    """Nobody can tell what is in the queue then."""
    table = json.load(lzma.open(TABLES[-1]))
    del (table["user_types"][name]["fields"] if field else table["user_types"])[field or name]
    assert answers(tmp_path, TABLES[-1], table, functions=[(INJECTED, 4, 5, 6)])[0] == stopped(BROKEN)


def test_what_the_trace_does_later_changes_nothing():
    """The queue is a part of what is known about the thread that runs."""
    run = threads()
    process.queued_before(run.world, [(CONTINUE, 0x123, 0, 0), "more"])
    assert ask(run, "NtResumeThread", TOP - 2, OUT).basis == "image"  # it was not suspended
    for call in (("NtSetInformationThread", TOP - 2, 0x11, 0, 0), ("NtQueueApcThread", TOP - 2, INJECTED, 1, 2, 3)):
        assert ask(run, *call).status == 0
    reply = ask(run, "NtDelayExecution", 1, SECOND)
    assert (reply.status, reply.basis, reply.target) == (0xC0000002, "unmodelled", "current thread")
    assert reply.detail == "would run ntdll.dll!NtContinue(0x123, 0x0, 0x0); more"
    run = threads()
    process.queued_before(run.world, [])
    assert not run.world.signals


def test_registers_of_a_32_bit_program_are_not_shown():
    """They have other places in a CONTEXT than those of a 64-bit one."""
    run, low = threads(), 0x77000000
    library = fakewin.make_ntdll()[0]
    run.source.modules.append(Module(low, len(library), "ntdll.dll"))
    run.source.add_region(Region(low, low + len(library), "PAGE_EXECUTE_WRITECOPY", False, "ntdll.dll"), library)
    process.queued_before(run.world, [(CONTINUE - fakewin.NTDLL + low, CONTEXT, 0, 0)])
    assert ask(run, "NtTestAlert").detail == f"would run ntdll.dll!NtContinue({CONTEXT:#x}, 0x0, 0x0)"
