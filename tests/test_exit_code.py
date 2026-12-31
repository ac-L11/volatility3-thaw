"""Whether another process has ended, and with what: as the image has it, in a what-if branch, and for a wait."""
import fakewin
import make_image
import pytest
import thaw
from fakewin import PEB
from test_plugin import run as plugin
from test_remote import FAILS, OPENED, SELF, UNKNOWN, basic, both, every_table, images, read  # noqa: F401
from test_sync import OUT, SECOND, ask, handles, number
from thawcore import kernel
from thawcore.source import Ended, Opened, ThreadFacts

ALIVE = (0x103, PEB + 0x5000, 0xF, 13, 1000, 4)
DONE, TIMEOUT = (0, *ALIVE[1:]), (0x102, "assumed")
ENDS = "process has ended"


@pytest.fixture
def run(both):  # noqa: F811
    return both[0]


def asked(run, name="NtQueryInformationProcess", *args):
    args = args or (0x40, 0, OUT, 48, 0)
    return kernel.alternatives(kernel.Call(name, run, [*args, *[0] * (12 - len(args))]))


def detail(run, handle=0x40, choice=None):
    return ask(run, "NtQueryInformationProcess", handle, 0, OUT, 48, 0, choice=choice).detail


def wait(run, handle=0x40, timeout=SECOND, choice=None):
    reply = ask(run, "NtWaitForSingleObject", handle, 0, timeout, choice=choice)
    return reply.status, reply.basis


def gone(run, status=42):
    """The process has ended before the image was taken."""
    known = run.source.processes[1]
    known.status, known.ended = status, True
    run.source.other = {1000: Ended(pid=1000, ppid=4, peb=PEB + 0x5000, affinity=0xF)}.get


def test_a_process_that_was_alive(run):
    assert basic(run) == (ALIVE, "image") and detail(run) == "basic information: has not ended"
    assert asked(run) == (ENDS,)
    assert run.world.ended == {} and basic(run) == (ALIVE, "image")  # to ask changes nothing
    assert detail(run, SELF) == "basic information" and ask(run, "NtQueryInformationProcess", 0x40, 26, OUT, 8, 0).detail == "32-bit PEB"
    reply = ask(run, "NtQueryInformationProcess", 0x40, 0, OUT, 48, 0, choice=ENDS)
    assert (reply.status, reply.basis, reply.detail, number(run, size=4)) == (0, "forced", "basic information: ended with 0x0", 0)
    assert basic(run) == basic(run, 0x44) == (DONE, "assumed") and asked(run) == ()  # by any handle from now on
    assert read(run) == FAILS and wait(run) == (0, "assumed")


def test_what_is_not_asked(run):
    """Only what the thread is told about another process that is alive can have another answer."""
    for args in ((SELF, 0, OUT, 48), (0x50, 0, OUT, 48), (0x40, 26, OUT, 8), (0x40, 0, OUT, 47), (0x40, 0, OUT + 1, 48), (0x48, 0, OUT, 48),
                 (0x58, 0, OUT, 48), (0x4C, 0, OUT, 48), (0x40, 0, 0x12340, 48), (0x40, 0, OUT, 48, 0x12340)):  # fmt: skip
        assert asked(run, "NtQueryInformationProcess", *args) == ()
    ask(run, "NtTerminateProcess", 0x40, 7)
    assert asked(run) == ()


@pytest.mark.parametrize("status", [42, 0, 0x103])
def test_a_process_that_had_ended(run, status):
    gone(run, status)
    assert basic(run) == ((status, *ALIVE[1:]), "image") and detail(run) == f"basic information: ended with {status:#x}"
    assert asked(run) == () and read(run) == FAILS and basic(run, kind=26, size=8) == ((0,), "image")
    assert wait(run) == wait(run) == wait(run, timeout=0) == (0, "image")
    assert asked(run, "NtWaitForSingleObject", 0x40, 0, SECOND) == ()
    ask(run, "NtTerminateProcess", 0x40, 7)
    assert basic(run) == ((status, *ALIVE[1:]), "image")  # too late


def test_a_process_that_was_about_to_end(run):
    """Its exit status is there already and stays, but a wait for it does not succeed yet."""
    run.source.processes[1].status, soon = 42, (42, *ALIVE[1:])
    assert basic(run) == (soon, "image") and detail(run) == "basic information: about to end with 0x2a"
    assert asked(run) == () and wait(run) == TIMEOUT  # it would be told the same
    assert wait(run, timeout=0) == (0, "assumed") and basic(run) == (soon, "assumed") and detail(run) == "basic information: ended with 0x2a"
    run.world.ended.clear()
    kernel.process.waited_for(run.world, run.source, 0x40)
    assert basic(run) == (soon, "assumed")


def test_an_exit_status_that_is_not_in_the_image(run):
    run.source.processes[1].status = None
    assert basic(run) == UNKNOWN and asked(run) == () and basic(run, kind=26, size=8) == ((0,), "image")
    run.source.processes[1:2] = []
    assert basic(run) == UNKNOWN


def test_a_wait_for_a_process(run):
    assert wait(run) == TIMEOUT and asked(run, "NtWaitForSingleObject", 0x40, 0, SECOND) == ("object signaled",)
    assert basic(run) == (ALIVE, "image")
    assert wait(run, choice="object signaled") == (0, "forced")
    assert basic(run) == (DONE, "assumed") and wait(run) == wait(run) == (0, "assumed") and read(run) == FAILS


def test_a_wait_without_a_limit_ends_with_the_process(run):
    assert wait(run, 0x54, 0) == (0, "assumed") and list(run.world.ended) == [4]
    assert basic(run) == (ALIVE, "image")  # it was another one
    assert wait(run, 0x42, 0) == (0, "assumed") and basic(run) == (DONE, "assumed")
    assert wait(run, 0x50, 0) == (0, "assumed") and basic(run, SELF)[0][0] == 0x103 and basic(run, SELF)[1] == "image"  # it goes on


def test_a_wait_for_several_objects(run):
    count, place = handles(run, 0x48, 0x40)
    ask(run, "NtWaitForMultipleObjects", count, place, 1, 0, 0)
    assert basic(run) == (ALIVE, "image")  # the event ended it
    ask(run, "NtSetEvent", 0x48, 0)
    assert ask(run, "NtWaitForMultipleObjects", count, place, 0, 0, 0).status == 0 and basic(run) == (DONE, "assumed")


def test_what_a_wait_does_not_change(run):
    ask(run, "NtTerminateProcess", 0x40, 7)
    assert wait(run) == (0, "assumed") and wait(run, timeout=0) == (0, "assumed") and basic(run)[0][0] == 7
    gone(run)
    run.world.ended.clear()
    wait(run, timeout=0)
    assert run.world.ended == {}


def test_a_handle_that_does_not_allow_to_end_the_process(run):
    ask(run, "NtClose", 0x5C)
    ask(run, "NtCreateEvent", OUT, 0x1F0003, 0, 0, 0)
    for handle, status in {0x44: 0xC0000022, 0x5C: 0xC0000008, 0x100000040: 0xC0000008, number(run): 0xC0000024}.items():
        reply = ask(run, "NtTerminateProcess", handle, 7)
        assert (reply.status, reply.basis, reply.detail) == (status, "image", "exit=0x7")
    assert basic(run) == (ALIVE, "image") and wait(run) == TIMEOUT and read(run)[1] == "image"


def test_a_process_without_an_id(run):
    """One that is not in the list, or that the trace made."""
    assert wait(run, 0x4C) == TIMEOUT
    ask(run, "NtTerminateProcess", 0x4C, 7)
    assert wait(run, 0x4C) == wait(run, 0x4E) == (0, "assumed")
    assert basic(run) == (ALIVE, "assumed") and detail(run) == "basic information: has not ended"  # it may have been this one


def test_a_trace_that_begins_with_the_end_of_a_wait(run):
    world, source = run.world, run.source
    for handle in (0, 0x48, 0x4C):  # nothing, an event, one that is not in the list
        kernel.process.waited_for(world, source, handle)
    assert world.ended == {} == world.signals
    kernel.process.waited_for(world, source, 0x43)
    assert basic(run) == (DONE, "assumed") and wait(run) == (0, "assumed")
    gone(run)
    world.ended.clear()
    kernel.process.waited_for(world, source, 0x40)
    assert basic(run) == ((42, *ALIVE[1:]), "image")


def test_the_threads_of_a_process_that_ends(run):
    """They end with it, and what the image knows about them is over."""
    thread = Opened("thread", 0x1FFFFF, ThreadFacts(1000, 5001, 0x304000, None, 3, 8, 0, {}))
    run.source.opened = {**OPENED, 0x68: thread}.get
    about = lambda: ask(run, "NtQueryInformationThread", 0x68, 0, OUT, 48, 0).basis  # noqa: E731
    ask(run, "NtCreateThreadEx", OUT, 0x1FFFFF, 0, 0x40, THERE, 0, 0, 0, 0, 0, 0)
    made = number(run)
    assert about() == "image"
    wait(run, 0x54, 0)
    assert about() == "image"  # another process
    wait(run, timeout=0)
    assert about() == "unmodelled" and wait(run, made) == (0, "assumed")


def test_the_threads_when_nobody_knows_which_process_ended(run):
    run.source.opened = {**OPENED, 0x68: Opened("thread", 0x1FFFFF, ThreadFacts(1000, 5001, 0x304000, None, 3, 8, 0, {})), 0x6C: Opened("thread", 0x1FFFFF)}.get
    ask(run, "NtSuspendThread", 0x6C, 0)  # from now on the trace follows this one, but does not know whose it is
    ask(run, "NtTerminateProcess", 0x4C, 7)
    assert ask(run, "NtQueryInformationThread", 0x68, 0, OUT, 48, 0).basis == "unmodelled" and wait(run, 0x6C) == TIMEOUT


# --- the plugin ---------------------------------------------------------------------------------------------

THERE = fakewin.STACK + 0x1000
MADE = [(0x37C, THERE)], {0x37C: ("Process", 0x1FFFFF, 1000)}, {THERE: b"explorer" * 512}


def told(tmp_path, isf, image, *options):
    """Of each trace: basis, detail and exit status of the question about the other process, and what reading its memory gave."""
    found = []
    for trace in plugin(tmp_path, isf, image, "windows.thaw", "--tid", "5000", *options):
        rows = [row for row in trace["__children"] if row["Call"] in ("NtQueryInformationProcess", "NtReadVirtualMemory")]
        found.append([(row["Basis"], row["Detail"], row["Result"]) for row in rows] + [trace["Detail"]])
    return found


@images
@every_table
def test_the_end_of_another_process(tmp_path, isf):
    base, ended = told(tmp_path, isf, make_image.make_reads(isf, *MADE), "--all-events")
    assert [basis for basis, *_ in base[:2]] == ["image"] * 2 and base[0][1] == "basic information: has not ended"
    assert ended[0] == ("forced", "basic information: ended with 0x0", "SUCCESS") and ended[1][0::2] == ("assumed", "PARTIAL_COPY")
    assert ended[2] == "process has ended (asked by trace base)"
    (base,) = told(tmp_path, isf, make_image.make_reads(isf, *MADE, ended=fakewin.TIME, status=0xC0000005))
    assert base[0] == ("image", "basic information: ended with 0xc0000005", "SUCCESS") and base[1][0::2] == ("assumed", "PARTIAL_COPY")
    (base,) = told(tmp_path, isf, make_image.make_reads(isf, *MADE, wait=0x37C))
    assert base[0] == ("assumed", "basic information: ended with 0x0", "SUCCESS")


@images
def test_the_analyst_is_told_about_the_budget(tmp_path):
    from test_plugin import TABLES

    image = make_image.make_reads(TABLES[0], *MADE)
    stops = [plugin(tmp_path, TABLES[0], image, "windows.thaw", "--tid", "5000", "--branches", "0", *more)[0]["__children"][-1] for more in (("--budget", "3"), ())]
    assert [(row["Call"], row["Detail"]) for row in stops] == [
        ("instruction budget used up", "more than --budget 3 lets it go on"), ("thread function returned", "-")]  # fmt: skip


def test_an_end_that_cannot_be_read():
    class Paged:
        @property
        def ExitStatus(self):
            raise thaw.exceptions.PagedInvalidAddressException("layer", 0, 0, 0)

    assert thaw.Thaw._end(Paged()) == (None, False)
