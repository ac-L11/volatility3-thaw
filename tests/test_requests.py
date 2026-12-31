"""Requests to drivers that had not ended when the image was taken, and the threads that wait for their end."""
import struct

import make_image
import pytest
from fakewin import CONTEXT, FakeProcess
from test_plugin import TABLES, run
from test_suspended import every_table, images
from thawcore import engine, explore
from thawcore.source import Request

STATUS, DATA = CONTEXT + 0x200, CONTEXT + 0x400
AFD, OTHER = "\\Driver\\AFD", "\\FileSystem\\Npfs"
BEFORE = [0xCCCCCCCC] * 4  # what is where the status block belongs
LISTEN = {"MajorFunction": 14, "MinorFunction": 3, "IoControlCode": 0x1200C, "OutputBufferLength": 20, "status": STATUS, "buffer": DATA}
PIPE = {"MajorFunction": 13, "IoControlCode": 0x110008, "driver": OTHER, "status": STATUS}
FOLDER = {"MajorFunction": 12, "MinorFunction": 2, "driver": OTHER, "status": STATUS}
SINGLE, SEVERAL = "NtWaitForSingleObject", "NtWaitForMultipleObjects"


def rows(folder, isf, name=SINGLE, **wait):
    """How the call of the thread is answered, what the status block has then, and why the trace ends."""
    (base,) = run(folder, isf, make_image.make_pending(isf, name, STATUS, **wait), "windows.thaw", "--tid", "5000", "--branches", "0")
    assert f"waiting in {name}" in base["Detail"]
    calls = [row for row in base["__children"] if row["Type"] == "syscall"]
    first = calls.pop(0) if calls and calls[0]["Call"] == name else None
    left = [int(row["Target"].split()[1][:-1], 16) for row in calls]
    end = next(row["Call"] for row in base["__children"] if row["Type"] == "stop")
    return first and tuple(first[column] for column in ("Result", "Basis", "Target", "Detail")), left, end


@images
@every_table
def test_wait_for_a_connection(tmp_path, isf):
    """The kernel has not written who connects, so there is nothing to go on with."""
    first, left, end = rows(tmp_path, isf, requests=[LISTEN])
    assert first == ("PENDING", "image", "<handle 0x70000>", "pending in \\Driver\\AFD") and not left
    assert "thread waits for a connection" in end


@images
@pytest.mark.parametrize("request_, end", [
    ({**LISTEN, "MinorFunction": 5}, "data from the network"), ({**LISTEN, "MinorFunction": 7}, "the network"),
    ({"MajorFunction": 3, "driver": OTHER, "status": STATUS}, "data to read"), ({"MajorFunction": 4, "driver": OTHER}, "the end of a write"),
    ({"MajorFunction": 14, "driver": "\\Driver\\Beep", "status": STATUS}, "the answer of a driver"),
    ({**PIPE, "status": 0}, "a client of a pipe"),  # nobody knows where the result belongs
])  # fmt: skip
def test_what_else_is_not_in_the_image(tmp_path, request_, end):
    first, left, stop = rows(tmp_path, TABLES[-1], requests=[request_])
    assert first[:2] == ("PENDING", "image") and not left and f"thread waits for {end}" in stop


@images
@every_table
def test_ends_that_bring_no_data(tmp_path, isf):
    """Whoever has the program look for itself what has changed tells it nothing that is not in the image."""
    for number, (request, status) in enumerate([
        (PIPE, 0), (FOLDER, 0x10C), ({**FOLDER, "waits": True}, 0x10C), ({**LISTEN, "MinorFunction": 45}, 0), ({**LISTEN, "MinorFunction": 1}, 0xC0000236),
    ]):  # fmt: skip
        first, left, _ = rows(tmp_path / str(number), isf, requests=[request])
        assert first[:2] == ("SUCCESS", "assumed") and left == [status, 0, 0, 0], request


@images
@every_table
def test_status_block_of_32_bit_code(tmp_path, isf):
    """It has half the size, and the request says so."""
    first, left, _ = rows(tmp_path, isf, requests=[{**FOLDER, "irp": {"AllocationFlags": 0x12}}])
    assert first[:2] == ("SUCCESS", "assumed") and left == [0x10C, 0, *BEFORE[2:]]


@images
def test_the_call_that_made_the_request(tmp_path):
    """Files that wait for the end themselves use an event in the file object.  The call returns the status."""
    request = {**FOLDER, "event": "file", "waits": True}
    first, left, _ = rows(tmp_path / "1", TABLES[-1], "NtReadFile", requests=[request])
    assert first[:2] == ("0x0000010c", "assumed") and left == [0x10C, 0, 0, 0]
    first, left, end = rows(tmp_path / "2", TABLES[-1], "NtReadFile", requests=[{**request, "MajorFunction": 3}])
    assert first[:2] == ("PENDING", "image") and "thread waits for data to read" in end


@images
def test_wait_for_the_file_itself(tmp_path):
    """If the program gave an event, the end of the request also signals the file only if the file is synchronous."""
    for event, waits, signals in (("file", False, True), ("both", False, False), ("both", True, True)):
        first, left, _ = rows(tmp_path / f"{event}{waits}", TABLES[-1], requests=[{**LISTEN, "event": event, "waits": waits}])
        assert (first and first[0], left) == (("PENDING", []) if signals else (None, BEFORE)), (event, waits)


@images
@pytest.mark.parametrize("name", (SEVERAL, SEVERAL + "32"))
def test_wait_for_several_objects(tmp_path, name):
    """Any: the first one is taken to end it.  Every: all of them must have ended."""
    second = {**LISTEN, "index": 1}
    assert rows(tmp_path / "1", TABLES[-1], name, requests=[second], objects=2)[:2] == (None, BEFORE)
    for number, wait in enumerate([{"requests": [LISTEN]}, {"requests": [second], "every": True}, {"requests": [PIPE, second], "every": True}]):
        first, left, end = rows(tmp_path / f"stops{number}", TABLES[-1], name, objects=2, **wait)
        assert first == ("PENDING", "image", "-", "pending in \\Driver\\AFD") and "a connection" in end and not left


@images
def test_request_of_another_thread(tmp_path):
    first, left, end = rows(tmp_path, TABLES[-1], requests=[LISTEN], other=True)
    assert first[:2] == ("PENDING", "image") and "a connection" in end


@images
def test_nothing_is_pending(tmp_path):
    """As before: the wait succeeds, and nothing is written."""
    assert rows(tmp_path / "none", TABLES[-1])[:2] == (None, BEFORE)
    assert rows(tmp_path / "over", TABLES[-1], state=1, requests=[LISTEN])[:2] == (None, BEFORE)  # the time was up, it is about to run
    damaged = {**LISTEN, "irp": {"Type": 5}}  # not a request
    assert rows(tmp_path / "damaged", TABLES[-1], requests=[damaged])[:2] == (None, BEFORE)


@images
def test_damaged_requests(tmp_path):
    """What can be read of them counts, and the search for them ends."""
    nowhere, file = 0xFFFFA0F000001000, "Tail__Overlay__OriginalFileObject"
    for number, requests in enumerate([
        [{**LISTEN, "next": "itself"}], [{**LISTEN, "next": nowhere}], [{**LISTEN, "irp": {"MdlAddress": nowhere}}],
        [{**LISTEN, "irp": {file: nowhere}}, LISTEN],
    ]):  # fmt: skip
        first, left, end = rows(tmp_path / str(number), TABLES[-1], requests=requests)
        assert first[:2] == ("PENDING", "image") and "thread waits for a connection" in end and not left, number
    assert rows(tmp_path / "file", TABLES[-1], requests=[{**LISTEN, "irp": {file: nowhere}}])[:2] == (None, BEFORE)


def frozen(name, *requests, branches=2):
    """Traces of a thread that was in ``name`` while these requests were pending."""
    source = FakeProcess(b"\xc3")
    state = engine.State(source.start())
    state.regs.update(rip=source.ntdll[name] + 0x14, rax=0, r10=0x70000)
    state.world.requests = list(requests)
    process = engine.Process(source)
    assert process.waiting_in(state) == name
    return explore.explore(process, state, branches)


def pending(minor, room=0, short=False, index=0):
    return Request(index, AFD, 14, minor, 0x12000 + 4 * minor, STATUS, short, DATA, room)


def test_all_requests_get_their_result():
    second = Request(0, OTHER, 13, 0, 0x110008, STATUS + 0x20, False, 0, 0)
    (base, *_) = frozen(SEVERAL, pending(1), second, branches=0)
    assert base.events[0].result == "SUCCESS" and base.stop == "thread function returned"


def after(name, request, choice):
    """The page of the program that has the results, once the request got this answer."""
    source = FakeProcess(b"\xc3")
    state = engine.State(source.start())
    state.regs.update(rip=source.ntdll[name] + 0x14, rax=0, r10=0x70000)
    state.world.requests = [request]
    process = engine.Process(source)
    process.waiting_in(state)
    run = engine.Engine(process, state)
    run.run(choice)
    return run.read(CONTEXT, 0x1000)


@pytest.mark.parametrize("room, address, name", [
    (20, bytes.fromhex("0200c350c0000201") + bytes(8), "192.0.2.1:50000"),
    (32, bytes.fromhex("1700c3500000000020010db8000000000000000000000001") + bytes(4), "[2001:db8::1]:50000"),
])  # fmt: skip
@pytest.mark.parametrize("short", (False, True))
def test_a_client_connects(room, address, name, short):
    """The address is made up, and it says so.  The layout is what mswsock.dll reads: a number, then the address."""
    base, branch = frozen(SINGLE, pending(3, room, short))
    assert base.events[0].basis == "image" and "thread waits for a connection" in base.stop
    assert (branch.question.choice, branch.events[0].basis, branch.events[0].result) == ("client connects", "forced", "SUCCESS")
    assert branch.events[0].detail == f"a connection from {name} (made up), status 0x0" and branch.stop == "thread function returned"
    page, before = after(SINGLE, pending(3, room, short), "client connects"), FakeProcess(b"\xc3").read(CONTEXT, 0x1000)
    data = struct.pack("<I", 1) + address
    status = struct.pack("<II" if short else "<QQ", 0, room)
    assert page == before[:0x200] + status + before[0x200 + len(status) : 0x400] + data + before[0x400 + room :]


@pytest.mark.parametrize("request_", [
    pending(3, 19), pending(3, 114), pending(32, 20), pending(5), Request(0, AFD, 14, 3, 0x1200C, 0, False, DATA, 20),
    Request(0, OTHER, 14, 3, 0x1200C, STATUS, False, DATA, 20),
])  # fmt: skip
def test_no_answer_where_its_place_is_not_known(request_):
    (base,) = frozen(SINGLE, request_)
    assert base.stop.startswith("thread waits for")


@pytest.mark.parametrize("minor", (5, 6))
@pytest.mark.parametrize("short", (False, True))
@pytest.mark.parametrize("room, got", [(10, 10), (4095, 64)])
def test_the_host_answers(minor, short, room, got):
    """The same data as for a request that the trace makes."""
    base, branch = frozen(SINGLE, pending(minor, room, short))
    assert base.events[0].basis == "image" and base.stop == "thread waits for data from the network"
    assert (branch.question.choice, branch.events[0].basis, branch.events[0].detail) == (
        "host answers", "forced", f"data from the network (made up), length={got:#x}, status 0x0")  # fmt: skip
    page, before = after(SINGLE, pending(minor, room, short), "host answers"), FakeProcess(b"\xc3").read(CONTEXT, 0x1000)
    status = struct.pack("<II" if short else "<QQ", 0, got)
    assert page == before[:0x200] + status + before[0x200 + len(status) : 0x400] + b"A" * got + before[0x400 + got :]


@images
@every_table
def test_where_the_image_says_that_the_data_goes(tmp_path, isf):
    """A driver that writes to the memory of the program itself has its address and size in a list of pages (MDL)."""
    place = STATUS + 0x1C
    for number, (request, changed) in enumerate([
        ({**LISTEN, "buffer": place}, [1, 0x50C30002]), ({**LISTEN, "MinorFunction": 5, "direct": (place, 5)}, [0x41414141, 0xCCCCCC41]),
    ]):  # fmt: skip
        image = make_image.make_pending(isf, SINGLE, STATUS, looks=16, requests=[request])
        _, branch = run(tmp_path / str(number), isf, image, "windows.thaw", "--tid", "5000", "--all-events")
        left = [int(row["Target"].split()[1][:-1], 16) for row in branch["__children"] if row["Call"] == "NtClose"]
        assert left[:2] == [0, 0] and left[7:9] == changed and left[4:7] == BEFORE[:3], request


def test_the_host_accepts_a_connection_that_was_on_its_way():
    """The same two answers as for a request that the trace makes."""
    base, branch = frozen(SINGLE, pending(1))
    assert (base.events[0].basis, base.events[0].detail) == ("assumed", "connect, status 0xc0000236")
    assert (branch.question.choice, branch.events[0].basis, branch.events[0].detail) == ("host accepts", "forced", "connect, status 0x0")
    assert after(SINGLE, pending(1), None)[0x200:0x210] == struct.pack("<QQ", 0xC0000236, 0)
    assert after(SINGLE, pending(1), "host accepts")[0x200:0x210] == bytes(16)
