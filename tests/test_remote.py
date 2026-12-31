"""Memory of another process: from the image, as far as the handle allows and the trace did not change it."""
import struct
from types import SimpleNamespace

import fakewin
import make_image
import pytest
import thaw
from fakewin import CONTEXT, PEB, FakeProcess
from test_plugin import TABLES, run
from test_sync import OUT, ask, number, start
from thawcore import engine, source
from thawcore.source import Opened, Region

SELF, THERE, FREE, LOST = (1 << 64) - 1, 0x900000, 0xA00000, 0x0BAD_0E00_0000_0000  # what engine.poison gives to r14
BUFFER, COUNT, DATA = CONTEXT + 0x400, CONTEXT + 0x900, CONTEXT + 0xA00
DENIED, WRONG_TYPE, CLOSED = (0xC0000022, "image"), (0xC0000024, "image"), (0xC0000008, "image")
FAILS, UNKNOWN = (0x8000000D, "assumed"), (0xC0000002, "unmodelled")
OPENED = {
    0x40: Opened("process", 0x1FFFFF, pid=1000), 0x44: Opened("process", 0x1000, pid=1000), 0x48: Opened("event", 0x1F0003),
    0x4C: Opened("process", 0x1FFFFF), 0x50: Opened("process", 0x1FFFFF, pid=4320), 0x54: Opened("process", 0x1FFFFF, pid=4),
    0x58: Opened("process", 0x10, pid=1000), 0x5C: Opened("process", 0x20, pid=1000), 0x60: Opened("process", 0x1FFFEF, pid=4320),
}  # fmt: skip


@pytest.fixture
def both():
    """The process that is traced and another one, which has three pages of its own, the last one never touched, and one that is missing."""
    ours, theirs = FakeProcess(b"\xc3"), FakeProcess(b"\xc3")
    theirs.pid, theirs.ppid, theirs.peb, theirs.affinity = 1000, 4, PEB + 0x5000, 0xF
    theirs.processes[1].priority = 13
    ours.processes = theirs.processes
    theirs.add_region(Region(THERE, THERE + 0x3000, "PAGE_READWRITE"), b"a" * 0x1000 + b"b" * 0x1000)
    theirs.add_region(Region(FREE, FREE + 0x2000, "PAGE_READONLY", False, "\\a.nls"), b"c" * 0x1000)
    ours.opened, ours.other = OPENED.get, {1000: theirs}.get
    return start(engine.Process(ours)), theirs


def read(run, address=THERE, size=8, handle=0x40):
    """What the program gets, or status and basis if that is nothing."""
    run.write(BUFFER, b"\xcc" * 16)
    run.write(COUNT, b"\xcc" * 8)
    reply = ask(run, "NtReadVirtualMemory", handle, address, BUFFER, size, COUNT)
    assert reply.status == 0 or reply.basis == "unmodelled" or number(run, COUNT) == 0
    if reply.status:
        assert run.read(BUFFER, 16) == b"\xcc" * 16
        return reply.status, reply.basis
    assert number(run, COUNT) == size
    return run.read(BUFFER, size), reply.basis


def write(run, address=THERE, data=b"new", handle=0x40):
    run.write(DATA, data)
    reply = ask(run, "NtWriteVirtualMemory", handle, address, DATA, len(data), COUNT)
    assert number(run, COUNT) == (0 if reply.status else len(data))
    return reply.status, reply.basis


def test_what_the_image_has_of_another_process(both):
    run, _ = both
    assert read(run) == read(run, handle=0x42) == read(run, handle=0x58) == (b"a" * 8, "image")  # the two lowest bits do not count
    reply = ask(run, "NtReadVirtualMemory", 0x40, THERE, BUFFER, 8, 0)
    assert (reply.target, reply.detail) == ("pid 1000", "0x900000 size=0x8")
    assert read(run, THERE + 0xFFC) == (b"aaaabbbb", "image")
    assert read(run, THERE + 0x1FFC) == (b"bbbb" + bytes(4), "assumed")  # nobody knows whether that page can be read
    assert run.read(THERE, 1) is None  # it is not in the process that is traced


def test_all_of_it_or_nothing(both):
    run, _ = both
    assert read(run, FREE + 0xFF8) == (b"c" * 8, "image")
    for address, size in {FREE + 0xFF9: 8, FREE + 0x1000: 1, FREE + 0x2000: 1, THERE - 1: 2, 0: 8, 0x7FFFFFFEFFFF: 2, SELF - 3: 8}.items():
        assert read(run, address, size) == FAILS
    assert read(run, size=0, handle=0x44) == read(run, size=0, handle=0x4C) == (b"", "image")  # nobody looks at the handle
    for handle, address in {0x40: THERE, SELF: CONTEXT}.items():
        run.write(COUNT, b"\xcc" * 8)
        reply = ask(run, "NtReadVirtualMemory", handle, address, CONTEXT + 0xFFC, 8, COUNT)  # the buffer ends where nothing is
        assert (reply.status, reply.basis, number(run, COUNT)) == (0xC0000005, "image", 0) and run.read(CONTEXT + 0xFFC, 4) == bytes(4)


def test_more_than_can_be_copied_is_not_called_a_success(both):
    run, _ = both
    assert read(run, size=(1 << 20) + 1) == read(run, CONTEXT, (1 << 20) + 1, SELF) == UNKNOWN


def test_a_handle_that_does_not_allow_it(both):
    run, _ = both
    assert read(run, handle=0x44) == read(run, handle=0x5C) == read(run, CONTEXT, handle=0x60) == DENIED
    assert write(run, handle=0x44) == write(run, handle=0x58) == DENIED
    assert read(run) == (b"a" * 8, "image")
    for access, expected in {0x10: (b"a" * 8, "image"), 0x1F0FFF: (b"a" * 8, "image"), 0x2000000: (b"a" * 8, "image"), 0x1020: DENIED}.items():
        run.write(DATA, struct.pack("<QQ", 1000, 0))
        assert ask(run, "NtOpenProcess", OUT, access, 0, DATA).status == 0
        assert read(run, handle=number(run)) == expected


def test_a_handle_that_is_not_known(both):
    """No list entry has the process, or its memory cannot be read, or the number is not in the image."""
    run, _ = both
    assert read(run, handle=0x4C) == read(run, handle=0x54) == read(run, handle=0x64) == read(run, handle=LOST) == FAILS
    ask(run, "NtCreateEvent", OUT, 0x1F0003, 0, 0, 0)
    assert read(run, handle=number(run)) == WRONG_TYPE and read(run, handle=SELF - 1) == WRONG_TYPE
    run.source.opened = {**OPENED, number(run) + 4: OPENED[0x40]}.get  # a number that the trace gives to something else
    assert read(run, handle=number(run) + 4) == FAILS


def test_a_handle_to_the_process_itself(both):
    run, _ = both
    run.write(DATA, b"mine")
    assert read(run, DATA, 4, 0x50) == read(run, DATA, 4, SELF) == (b"mine", "image")
    assert write(run, DATA + 8, b"more", 0x50) == (0, "image") and run.read(DATA + 8, 4) == b"more"
    assert not run.world.remote


def test_a_handle_that_was_closed(both):
    run, _ = both
    for options, expected in {2: (b"a" * 8, "image"), 0: DENIED}.items():
        ask(run, "NtDuplicateObject", SELF, 0x40, SELF, OUT, 0x1000, 0, options)
        assert number(run) >= 0x70000 and read(run, handle=number(run)) == expected
        ask(run, "NtClose", number(run))
        assert read(run, handle=number(run)) == CLOSED
    ask(run, "NtDuplicateObject", SELF, 0x40, SELF, OUT, 0, 0, 3)  # DUPLICATE_CLOSE_SOURCE
    assert read(run) == read(run, handle=0x43) == write(run) == CLOSED and read(run, handle=number(run)) == (b"a" * 8, "image")
    ask(run, "NtClose", 0x59)  # the two lowest bits do not count
    ask(run, "NtDuplicateObject", SELF, 0x5C, 0x40 + 0x14, 0, 0, 0, 3)  # to another process
    assert read(run, handle=0x58) == CLOSED and write(run, handle=0x5C) == CLOSED
    ask(run, "NtClose", 0x48)  # what is known about other handles did not change
    assert not {0x48, 0x40000} & run.world.closed


def test_a_number_of_another_process_is_not_ours(both):
    run, _ = both
    reply = ask(run, "NtDuplicateObject", 0x40, 0x44, SELF, OUT, 0, 0, 3)
    assert reply.target == "<handle 0x44>" and not run.world.closed


def test_what_the_trace_wrote_there(both):
    run, _ = both
    assert write(run, THERE + 2, b"new") == write(run, FREE + 0x1000, b"seen") == (0, "assumed")
    assert read(run) == (b"aanewaaa", "assumed") and read(run, handle=0x58) == (b"aanewaaa", "assumed")
    assert read(run, THERE + 5) == (b"a" * 8, "image") and read(run, THERE, 2) == (b"aa", "image")
    assert read(run, FREE + 0x1000, 4) == (b"seen", "assumed") and read(run, FREE + 0x1000, 5) == FAILS  # nothing else of that page is known
    write(run, THERE + 3, b"xyz")
    assert read(run) == (b"aanxyzaa", "assumed")
    write(run, THERE + 1, b"")
    write(run, THERE + 0x100, b"to pid 4", 0x54)
    assert read(run, THERE + 0x100) == (b"a" * 8, "image")
    copy = engine.Engine(run.process, run.snapshot())
    assert write(copy, THERE, b"other") == (0, "assumed") and read(run) == (b"aanxyzaa", "assumed")  # each branch has its own


def test_a_large_write_is_remembered_as_far_as_it_was_read(both):
    run, _ = both
    run.source.add_region(Region(0xC00000, 0xE00000, "PAGE_READWRITE"), b"z" * 0x200000)
    assert ask(run, "NtWriteVirtualMemory", 0x40, THERE - 0x100000 + 4, 0xC00000, 0x101000, 0).status == 0
    assert read(run, THERE, 4) == (b"zzzz", "assumed") and read(run) == FAILS and read(run, THERE + 0x1004) == (b"b" * 8, "image")


def test_a_write_to_a_process_that_is_not_known_may_have_been_to_this_one(both):
    run, _ = both
    assert write(run, THERE + 4, b"?", 0x4C) == (0, "assumed")
    assert read(run) == FAILS and read(run, THERE, 4) == (b"aaaa", "image")


@pytest.mark.parametrize("change", ["protect", "guard", "allocate", "free", "release", "unmap", "map"])
def test_memory_that_the_trace_changed_in_another_way(both, change):
    run, _ = both
    size = 0 if change == "release" else 0x100
    run.write(OUT, struct.pack("<QQ", THERE + 0x1010, size))
    if change in ("protect", "guard"):
        assert ask(run, "NtProtectVirtualMemory", 0x40, OUT, OUT + 8, 4, COUNT).status == 0
        assert read(run, THERE + 0x1000) == (b"b" * 8, "image")  # it can still be read
        ask(run, "NtProtectVirtualMemory", 0x40, OUT, OUT + 8, 1 if change == "protect" else 0x104, COUNT)
    elif change == "allocate":
        ask(run, "NtAllocateVirtualMemory", 0x40, OUT, 0, OUT + 8, 0x3000, 4)
    elif change in ("free", "release"):
        ask(run, "NtFreeVirtualMemory", 0x40, OUT, OUT + 8, 0x8000)
    elif change == "unmap":
        ask(run, "NtUnmapViewOfSection", 0x40, THERE + 0x1010)
    else:
        ask(run, "NtMapViewOfSection", 0x90, 0x40, OUT, 0, 0, 0, OUT + 8, 2, 0, 4)
        assert not run.world.views and read(run, number(run)) == FAILS
        return
    whole = change in ("release", "unmap")  # without a size, all of the region
    assert read(run, THERE + 0x1000) == read(run, THERE + 0x1FF8) == FAILS
    assert read(run, THERE + 0x800) == (FAILS if whole else (b"a" * 8, "image"))
    assert read(run, FREE) == (b"c" * 8, "image")
    write(run, THERE + 0x1000, b"code")
    assert read(run, THERE + 0x1000, 4) == (b"code", "assumed") and read(run, THERE + 0x1000, 5) == FAILS


def test_a_process_that_the_trace_ended(both):
    run, _ = both
    assert ask(run, "NtTerminateProcess", 0x40, 7).status == 0
    assert read(run) == read(run, handle=0x58) == FAILS
    assert basic(run) == ((7, PEB + 0x5000, 0xF, 13, 1000, 4), "assumed")
    ask(run, "NtTerminateProcess", 0x40, 8)
    assert basic(run)[0][0] == 7  # the first one counts


def test_a_process_that_the_trace_ended_and_nobody_knows_which(both):
    run, _ = both
    before, itself = basic(run), basic(run, SELF)
    assert ask(run, "NtTerminateProcess", 0x4C, 7).status == 0
    assert basic(run, SELF) == itself and itself[0][0] == 0x103 and itself[1] == "image"
    assert basic(run) == (before[0], "assumed") and read(run) == (b"a" * 8, "assumed")  # it may have been this one


# --- NtQueryInformationProcess ----------------------------------------------------------------------------


def basic(run, handle=0x40, kind=0, size=48, buffer=OUT, p_length=COUNT):
    run.write(OUT, b"\xcc" * 64)
    run.write(COUNT, bytes(8))
    reply = ask(run, "NtQueryInformationProcess", handle, kind, buffer, size, p_length)
    if reply.status:
        assert run.read(OUT, 64) == b"\xcc" * 64 and number(run, COUNT) == 0
        return reply.status, reply.basis
    assert number(run, COUNT) == (size if p_length else 0) and run.read(OUT + size, 64 - size) == b"\xcc" * (64 - size)
    values = struct.unpack("<I4x2Qi4x2Q" if kind == 0 else "<Q", run.read(OUT, size))
    return values, reply.basis


def test_what_the_kernel_knows_about_a_process(both):
    run, theirs = both
    answer = (0x103, PEB + 0x5000, 0xF, 13, 1000, 4), "image"
    assert basic(run) == basic(run, 0x47) == basic(run, p_length=0) == answer
    assert basic(run, SELF) == basic(run, 0x50) == ((0x103, PEB, 1, 8, 4320, 1000), "image")
    assert basic(run, kind=26, size=8) == basic(run, SELF, 26, 8) == ((0,), "image")  # no 32-bit code
    theirs.wow64 = True
    assert basic(run, kind=26, size=8) == UNKNOWN
    theirs.peb32 = 0x5001000
    assert basic(run, kind=26, size=8) == ((0x5001000,), "image")


def test_the_checks_of_a_question_about_a_process(both):
    """In the order of the original: each question is wrong in everything that is looked at later, too."""
    run, _ = both
    bad = 0x12340
    assert basic(run, 0x48, 0, 47, bad + 1, bad) == (0x80000002, "image")
    assert basic(run, 0x48, 0, 47, bad, bad) == (0xC0000005, "image")
    assert basic(run, SELF - 1, 0, 47, bad) == basic(run, 0x40, 26, 48, bad) == (0xC0000004, "image")
    assert basic(run, SELF - 1, buffer=bad) == WRONG_TYPE and basic(run, 0x58, buffer=bad) == DENIED
    assert basic(run, buffer=bad) == (0xC0000005, "image")
    assert basic(run, size=64) == basic(run, 0x4C) == basic(run, 0x54) == basic(run, 0x64) == UNKNOWN
    assert basic(run, kind=7, size=8) == UNKNOWN
    ask(run, "NtClose", 0x40)
    assert basic(run) == CLOSED
    run.source.opened = {0x40 + i: Opened("process", access, pid=1000) for i, access in enumerate((0x400, 0x28, 0x8), 4) for i in [4 * i]}.get
    assert basic(run, 0x50) == basic(run, 0x54) != DENIED == basic(run, 0x58)


# --- the plugin ---------------------------------------------------------------------------------------------

images = pytest.mark.skipif(not TABLES, reason="THAW_ISF missing")
every_table = pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
PAGE_TABLE, THEIR = 0x4067, 0x5000
ENTRIES = {  # page directory entry and page table entry -> what another process gets of the page, and whether that is certain
    (PAGE_TABLE, THEIR | 0x67): (b"mine", True), (PAGE_TABLE, THEIR | 0x880): (b"mine", True),  # in use, and in transition
    (PAGE_TABLE, THEIR | 0x205): (b"mine", True),  # copied when it is written to: this bit means something else in an entry that is in use
    (PAGE_TABLE, THEIR | 0xA80): (None, False), (PAGE_TABLE, THEIR | 0xB00): (None, False),  # the same for a guard page and without access
    (PAGE_TABLE, 0x080): (bytes(4), False), (PAGE_TABLE, 0x200): (None, False), (PAGE_TABLE, 0x300): (None, False),  # never touched, given back, no access
    (PAGE_TABLE, THEIR | 0x80): (None, False), (PAGE_TABLE, 0x9000 | 0x67): (None, False), (0x9067, 0): (None, False),  # in the page file, outside of the image
}
OF_A_FILE = {  # the same for a page that another process has, too
    (PAGE_TABLE, THEIR | 0x67): (b"mine", True), (PAGE_TABLE, 0): (b"file", True), (PAGE_TABLE, 0xFFFFFFFF0420): (b"file", True),  # its own, never touched, shared
    (PAGE_TABLE, THEIR | 0x20): (b"file", False), (PAGE_TABLE, 0x9000 | 0x67): (b"file", False),  # its own, so nobody knows whether it is the same
    (PAGE_TABLE, 0xFFFFFFFF0400): (b"file", True), (PAGE_TABLE, 0xFFFFFFFF00000420): (b"file", True),  # says where the shared entry is, or that the VAD does
    (PAGE_TABLE, 0xFFFFFFFF00000620): (None, False), (PAGE_TABLE, 0xFFFFFFFF00000700): (None, False),  # the latter for a guard page and without access
    (0x9067, 0): (b"file", False), (0x4880, 0): (b"file", False),  # nobody knows the entry: see VolatilitySource._misread
}


@pytest.mark.parametrize("private, entries", [*[(True, entries) for entries in ENTRIES], *[(False, entries) for entries in OF_A_FILE]])
def test_what_another_process_would_get_of_a_page(monkeypatch, private, entries):
    from volatility3.framework import contexts
    from volatility3.framework.layers import intel, physical

    monkeypatch.setattr(thaw, "source", source, raising=False)  # outside of Volatility it is not found
    memory, address = bytearray(0x7000), 0x7FFA10005000
    for place, value in {0x1000 + (address >> 39 & 511) * 8: 0x2067, 0x2000 + (address >> 30 & 511) * 8: 0x3067, 0x4000: 0x6067,
                         0x3000 + (address >> 21 & 511) * 8: entries[0], 0x4000 + 5 * 8: entries[1]}.items():  # fmt: skip
        memory[place : place + 8] = value.to_bytes(8, "little")
    memory[0x5000:0x5004] = b"mine"
    context = contexts.Context()
    context.add_layer(physical.BufferDataLayer(context, "test.memory", "memory", bytes(memory)))
    context.config["test.layer.memory_layer"], context.config["test.layer.page_map_offset"] = "memory", 0x1000
    layer = intel.WindowsIntel32e(context, "test.layer", "layer")
    kind = type("Both", (thaw.VolatilitySource, source.Source), {})  # as inside of Volatility
    module = [] if private else [source.Module(address, 0x1000, "a.dll")]
    itself = kind(layer, None, None, *[lambda *_: None] * 3, regions=[Region(address, address + 0x1000, "", private)], modules=module)
    itself._read_only[address] = [(address, address + 0x1000)]
    itself._shared[address] = [SimpleNamespace(_translate_entry=lambda _: (1, 11), read=lambda _, size: b"file".ljust(size, b"\0"))]
    data, certain = itself.shown(address + 0x123)
    assert (data and data[:4], certain) == (ENTRIES if private else OF_A_FILE)[entries]
    itself.regions[0].protection = "PAGE_NOACCESS"  # counts only for a page that was never touched
    assert itself.shown(address) == ((None, False) if entries == (PAGE_TABLE, 0) else (data, certain))


def test_a_process_with_32_bit_code():
    known = SimpleNamespace(Pcb=SimpleNamespace(Affinity=SimpleNamespace(Bitmap=[3, 0])), get_is_wow64=lambda: True,
                            get_wow_64_process=lambda: SimpleNamespace(Peb=0x5001000))  # fmt: skip
    assert thaw.Thaw._basic(known) == {"affinity": 3, "peb32": 0x5001000}
    known.get_wow_64_process = lambda: None
    assert thaw.Thaw._basic(known) == {"affinity": 3}


def told(tmp_path, isf, *image):
    """The answers of a trace, see make_image.make_reads: target, result, basis, and what was read as 8 bytes."""
    (base,) = run(tmp_path, isf, make_image.make_reads(isf, *image), "windows.thaw", "--tid", "5000", "--branches", "0")
    answers = []
    for row in base["__children"]:
        if row["Call"] in ("NtReadVirtualMemory", "NtQueryInformationProcess"):
            answers.append([row["Target"], row["Result"].split()[0], row["Basis"]])
        elif row["Call"] == "NtClose":
            answers[-1].append(int(row["Target"].split()[1].rstrip(">"), 16).to_bytes(8, "little"))
    return answers


@images
@every_table
def test_a_process_reads_another_one(tmp_path, isf):
    there = fakewin.STACK + 0x1000
    data = {there: b"explorer" * 512, there + 0x1000: b"nextpage" * 512}
    opened = {0x37C: ("Process", 0x1FFFFF, 1000), 0x380: ("Process", 0x1000, 1000), 0x384: ("Process", 0x1FFFFF, None)}
    reads = [(0x37C, there), (0x37C, there + 0xFFC), (0x380, there), (0x384, there), (0x37C, there + 0x2000), (0x37C, there + 0x3000), (0x37C, there + 0x4000)]
    asked, *answers = told(tmp_path, isf, reads, opened, data, {there + 0x2000: 0x5080, there + 0x3000: 0x200, there + 0x4000: 0}, 0)
    assert asked == ["pid 1000", "SUCCESS", "image", *[value.to_bytes(8, "little") for value in (PEB, 0xF, 13, 1000, 4)]]
    assert answers == [
        ["pid 1000", "SUCCESS", "image", b"explorer"], ["pid 1000", "SUCCESS", "image", b"orernext"],
        ["pid 1000", "ACCESS_DENIED", "image", bytes(8)], ["<handle 0x384>", "PARTIAL_COPY", "assumed", bytes(8)],
        *[["pid 1000", "PARTIAL_COPY", "assumed", bytes(8)]] * 2, ["pid 1000", "SUCCESS", "assumed", bytes(8)],  # never touched: its VAD tells
    ]  # fmt: skip
    done, answer = told(tmp_path, isf, reads[:1], opened, data, {}, fakewin.TIME, 42)  # its page tables belong to somebody else by now
    assert done == asked and answer == ["pid 1000", "PARTIAL_COPY", "assumed", bytes(8)]
