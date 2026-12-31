"""Views that are taken away, and memory whose written pages Windows remembers (MEM_WRITE_WATCH)."""
import struct

import pytest
from fakewin import CONTEXT, INJECTED, KERNEL32, FakeProcess
from test_core import trace
from thawcore import engine, kernel
from thawcore.nt import memory
from thawcore.source import Region

SELF, LOST = (1 << 64) - 1, 0x0BAD_0E00_0000_0000  # what engine.poison gives to r14
PRIVATE, VIEW, FILE, WATCHED = 0x700000, 0x720000, 0x740000, 0x760000
OUT, COUNT, UNIT, PAGES = CONTEXT + 0x800, CONTEXT + 0x810, CONTEXT + 0x818, CONTEXT + 0x900
NOT_MAPPED, DONE = (0xC0000019, "image"), (0, "assumed")


@pytest.fixture
def source():
    source = FakeProcess(b"\xc3")
    source.add_region(Region(PRIVATE, PRIVATE + 0x2000, "PAGE_READWRITE"), b"p" * 0x2000)
    source.add_region(Region(VIEW, VIEW + 0x3000, "PAGE_READWRITE", False), b"v" * 0x3000)
    source.add_region(Region(FILE, FILE + 0x1000, "PAGE_READONLY", False, "\\Windows\\a.nls"), b"f" * 0x1000)
    source.add_region(Region(WATCHED, WATCHED + 0x6000, "PAGE_READWRITE", watch=1), b"w" * 0x6000)
    source.written = lambda region: None if region.watch is None else frozenset((WATCHED + 0x1000, WATCHED + 0x4000))
    return source


def start(source):
    return engine.Engine(engine.Process(source), engine.State(source.start(), last_unbacked=INJECTED))


def ask(run, name, *args):
    reply = kernel.answer(kernel.Call(name, run, [*args, *[0] * (12 - len(args))]))
    return reply.status, reply.basis


def number(run, at=OUT):
    return struct.unpack("<Q", run.read(at, 8))[0]


def unmap(run, address, process=SELF):
    return ask(run, "NtUnmapViewOfSection", process, address)


def mapped(run, process=SELF):
    """A new view of a section."""
    run.write(OUT, struct.pack("<QQ", 0, 0x2000))
    assert ask(run, "NtMapViewOfSection", 0x50, process, OUT, 0, 0, 0, OUT + 8, 2, 0, 4) == DONE
    return number(run)


def allocated(run, size, kind=0x3000, base=0):
    run.write(OUT, struct.pack("<QQ", base, size))
    assert ask(run, "NtAllocateVirtualMemory", SELF, OUT, 0, OUT + 8, kind, 4) == (0, "image")
    return number(run)


def written(run, first=WATCHED, size=0x6000, most=8, flags=0, process=SELF, pages=PAGES):
    """The answer of NtGetWriteWatch and the pages it gives."""
    run.write(COUNT, struct.pack("<QQ", most, 0xCCCCCCCCCCCCCCCC))
    reply = ask(run, "NtGetWriteWatch", process, flags, first, size, pages, COUNT, UNIT)
    if reply[0]:
        assert (number(run, COUNT), number(run, UNIT)) == (most, 0xCCCCCCCCCCCCCCCC)
        return reply
    assert number(run, UNIT) == 0xCCCCCCCC00001000
    return (*reply, [page - first >> 12 for page in struct.unpack(f"<{number(run, COUNT)}Q", run.read(pages, 8 * number(run, COUNT)))])


def test_a_view_of_the_image_is_gone_as_a_whole(source):
    run = start(source)
    assert run.read(VIEW, 4) == b"vvvv" and run.read(VIEW + 0x2000, 1) == b"v"
    assert unmap(run, VIEW + 0x1234) == DONE  # any address inside of it will do
    assert unmap(run, VIEW) == NOT_MAPPED
    assert run.read(VIEW, 1) is run.read(VIEW + 0x2000, 1) is None and not run.is_mapped(VIEW + 0x2FFF)
    assert run.extent(VIEW)[1:4] == (FILE - VIEW, 1, 0x10000)  # one free range up to the next memory
    assert run.extent(VIEW - 0x1000)[1] == FILE - VIEW + 0x1000
    assert run.read(FILE, 1) == b"f" and "is not mapped" in run._why(VIEW)


def test_what_is_no_view_stays(source):
    run = start(source)
    own = allocated(run, 0x1000)
    for address in (PRIVATE, own, 0, 0x123, FILE + 0x1000, CONTEXT, 0x7FFFFFFF0000, 1 << 63, SELF):
        assert unmap(run, address) == NOT_MAPPED
        assert ask(run, "NtUnmapViewOfSectionEx", SELF, address, 1) == NOT_MAPPED
    assert run.read(PRIVATE, 1) == b"p" and run.is_mapped(own)


def test_a_view_of_the_trace(source):
    run = start(source)
    first, second = mapped(run), mapped(run)
    run.write(first, b"code"), run.write(second, b"data")
    run.world.allocations[first] = run.world.allocations[first][0], 0x40
    assert ask(run, "NtUnmapViewOfSectionEx", SELF, first + 0x1008, 0) == DONE
    assert [a.data for a in run.artifacts] == [b"code"]  # what could run there is not lost
    assert unmap(run, first) == NOT_MAPPED and run.read(first, 1) is None and run.read(second, 4) == b"data"
    assert allocated(run, 0x1000, base=first) == first and unmap(run, first) == NOT_MAPPED  # no view any more
    run.write(OUT, struct.pack("<QQ", second, 0))
    assert ask(run, "NtFreeVirtualMemory", SELF, OUT, OUT + 8, 0x8000) == (0xC0000002, "unmodelled")
    assert unmap(run, second) == DONE


def test_a_view_in_another_process_is_not_here(source):
    run = start(source)
    run.write(OUT + 0x10, struct.pack("<QQ", 1000, 0))
    assert ask(run, "NtOpenProcess", OUT, 0x1FFFFF, OUT + 0x20, OUT + 0x10)[0] == 0
    other = number(run)
    there = mapped(run, other)
    assert unmap(run, there) == NOT_MAPPED
    assert [unmap(run, address, other) for address in (there, VIEW, 0x123)] == [DONE] * 3  # nothing is known about it
    assert run.read(VIEW, 1) == b"v"
    assert unmap(run, mapped(run, 0x40)) == DONE  # a handle from the image can be this process


def test_new_memory_where_a_view_was(source):
    """It is empty, private and not part of the file."""
    run = start(source)
    run.ensure(FILE, 1)
    assert run.zone(FILE) == "file"
    unmap(run, FILE)
    assert run.zone(FILE) is engine.UNBACKED
    assert allocated(run, 0x1000, base=FILE) == FILE
    assert run.read(FILE, 4) == bytes(4) and run.zone(FILE) is engine.UNBACKED and run.extent(FILE)[4] == 0x20000
    assert unmap(run, FILE) == NOT_MAPPED
    assert run.zone(KERNEL32).name == "kernel32.dll"
    unmap(run, KERNEL32 + 0x1000)
    assert allocated(run, 0x1000, base=KERNEL32) == KERNEL32 and run.zone(KERNEL32) is engine.UNBACKED


def test_code_and_rights_of_a_view_that_goes_away(source):
    run = start(source)
    run.write(CONTEXT + 0x100, struct.pack("<QQ", VIEW, 0x1000))
    assert ask(run, "NtProtectVirtualMemory", SELF, CONTEXT + 0x100, CONTEXT + 0x108, 0x40, UNIT) == (0, "image")
    run.write(VIEW, b"\xc3unpacked")
    run.world.protections[PRIVATE] = 0x40
    run.ensure(PRIVATE, 1)
    unmap(run, VIEW)
    assert [(a.target, a.data[:9]) for a in run.artifacts] == [(hex(VIEW), b"\xc3unpacked")]
    assert run.protection(VIEW) == 1 and list(run.world.protections) == [PRIVATE]


def test_unmap_checks_flags_address_and_handle_in_this_order(source):
    run = start(source)
    ex = lambda *args: ask(run, "NtUnmapViewOfSectionEx", *args)  # noqa: E731
    assert ex(0, SELF, 4) == ex(SELF, VIEW, 0xFFFFFFFC) == (0xC000000D, "image")
    assert ex(0, SELF, 2) == ex(0, SELF, 0) == NOT_MAPPED
    assert ex(SELF, VIEW, 2) == ex(0, 0, 3) == (0xC0000002, "unmodelled")
    assert ask(run, "NtUnmapViewOfSection", SELF, VIEW, 0xCCCE) == DONE  # has no such argument
    ask(run, "NtCreateEvent", OUT, 0x1F0003, 0, 0, 0)
    event = number(run)
    assert [unmap(run, FILE, h) for h in (event, SELF - 1, 0, 1 << 40)] == [(status, "image") for status in (0xC0000024, 0xC0000024, 0xC0000008, 0xC0000008)]
    ask(run, "NtClose", event)
    assert unmap(run, FILE, event) == (0xC0000008, "image")
    assert run.read(FILE, 1) == b"f"


def test_unmap_with_a_handle_to_this_process(source):
    run = start(source)
    run.write(OUT + 0x10, struct.pack("<QQ", 4320, 0))
    ask(run, "NtOpenProcess", OUT, 0x1FFFFF, OUT + 0x20, OUT + 0x10)
    handle = number(run)
    ask(run, "NtDuplicateObject", SELF, handle, SELF, OUT, 0x400, 0, 0)  # only the right to ask questions
    assert unmap(run, VIEW, number(run)) == (0xC0000022, "image")
    assert unmap(run, VIEW, handle + 1) == DONE and unmap(run, VIEW) == NOT_MAPPED  # the two lowest bits do not count
    assert unmap(run, PRIVATE, handle) == NOT_MAPPED


def test_unmap_with_what_the_image_does_not_have(source):
    """A handle from the image can be any process, and r12 to r15 can be missing."""
    run = start(source)
    for process, address in ((0x40, VIEW), (LOST, VIEW), (SELF, LOST), (LOST, LOST)):
        assert unmap(run, address, process) == ask(run, "NtUnmapViewOfSectionEx", process, address, 0) == DONE
    assert run.read(VIEW, 1) == b"v"


def test_pages_that_were_written_before_and_during_the_trace(source):
    run = start(source)
    assert written(run) == (0, "assumed", [1, 4])  # a write that changed nothing cannot be seen
    run.write(WATCHED + 0x2FFF, b"xy")
    assert written(run) == (0, "assumed", [1, 2, 3, 4])
    assert written(run, WATCHED + 0x1000, 0x4000) == (0, "image", [0, 1, 2, 3])  # there is no other page
    assert written(run, most=2) == (0, "assumed", [1, 2])  # page 0 is not among them
    assert written(run, WATCHED + 0x1000, 0x5000, most=3) == (0, "image", [0, 1, 2])
    assert written(run, WATCHED + 0x1000, 1) == (0, "image", [0])
    run.write(WATCHED + 0x3000, b"w")
    assert written(run) == (0, "assumed", [1, 2, 4])  # as before the trace


def test_a_reset_forgets_only_what_it_covers(source):
    run = start(source)
    run.write(WATCHED, b"x")
    assert written(run, most=2, flags=1) == (0, "image", [0, 1])
    assert written(run) == (0, "assumed", [4])
    run.write(WATCHED, b"y")
    assert written(run) == (0, "assumed", [0, 4])
    assert ask(run, "NtResetWriteWatch", SELF, WATCHED, 0x1000) == (0, "image")
    assert written(run) == (0, "assumed", [4])
    run.write(WATCHED, b"w")  # what the image has is a change now
    assert written(run) == (0, "assumed", [0, 4])
    assert written(run, flags=1, pages=WATCHED + 0x3000) == (0, "assumed", [0, 4])
    assert written(run) == (0, "assumed", [3])  # the answer itself was written after the reset
    run.write(WATCHED, b"z")
    assert written(run, flags=1, pages=WATCHED + 0x3000) == (0, "assumed", [0, 3])
    assert written(run) == (0, "assumed", [3])  # also if it went to a page that it reports
    assert ask(run, "NtResetWriteWatch", SELF, WATCHED + 0x5FFF, 1) == (0, "image")
    assert ask(run, "NtResetWriteWatch", SELF, WATCHED, 0x6000) == (0, "image")
    assert written(run) == (0, "assumed", [])


def test_the_watch_survives_a_question(source):
    """Each answer that is tried starts from a copy of the state."""
    run = start(source)
    run.write(WATCHED, b"x"), run.write(WATCHED + 0x1000, b"x")
    written(run, WATCHED, 0x1000, flags=1), unmap(run, VIEW)
    view = mapped(run)
    state = run.snapshot()
    copy = engine.Engine(run.process, state)
    assert written(copy) == (0, "assumed", [1, 4]) and unmap(copy, VIEW) == NOT_MAPPED and unmap(copy, view) == DONE
    copy.write(WATCHED, b"y")
    assert written(copy) == (0, "assumed", [0, 1, 4])
    assert ask(copy, "NtResetWriteWatch", SELF, WATCHED, 0x6000) == (0, "image")
    assert written(run) == (0, "assumed", [1, 4]) and run.is_mapped(view)


def test_memory_that_the_trace_watches(source):
    run = start(source)
    plain, own = allocated(run, 0x3000), allocated(run, 0x3000, 0x203000)
    assert written(run, plain, 0x3000) == written(run, mapped(run), 0x1000) == (0xC00000EF, "image")
    assert written(run, own, 0x3000) == (0, "assumed", [])
    run.write(own + 0x1000, b"x")
    assert allocated(run, 0x1000, 0x1000, own) == own  # to commit a part changes nothing
    assert written(run, own, 0x3000, flags=1) == (0, "assumed", [1])
    assert written(run, own, 0x3001) == (0xC00000EF, "image")
    run.write(OUT, struct.pack("<QQ", own, 0))
    assert ask(run, "NtFreeVirtualMemory", SELF, OUT, OUT + 8, 0x8000) == (0, "image")
    assert written(run, own, 0x1000) == (0xC00000EF, "image") and run.world.watched == {}
    unmap(run, VIEW)
    assert written(run, allocated(run, 0x1000, 0x203000, VIEW), 0x1000) == (0, "assumed", [])  # where a view of the image was


@pytest.mark.parametrize("name", ["NtGetWriteWatch", "NtResetWriteWatch"])
def test_no_answer_about_what_is_not_known(source, name):
    unknown = (0xC0000002, "unmodelled")
    run = start(source)
    get = [SELF, 0, WATCHED, 0x1000, PAGES, COUNT, UNIT]
    args = get if name == "NtGetWriteWatch" else [SELF, WATCHED, 0x1000]
    run.write(COUNT, struct.pack("<Q", 8))
    for index in range(len(args)):
        if (name, index) != ("NtGetWriteWatch", 1):  # 32 bits wide
            assert ask(run, name, *args[:index], LOST, *args[index + 1 :]) == unknown
    assert ask(run, name, 0x40, *args[1:]) == unknown  # some process
    if name == "NtGetWriteWatch":
        assert ask(run, name, LOST, 2, *args[2:]) == (0xC00000F0, "image")  # wrong whatever the process is
    del source.written
    source.regions[[r.start for r in source.regions].index(WATCHED)].watch = None
    assert ask(run, name, *args) == unknown  # the image does not tell what was written, or whether it is watched
    assert ask(run, name, *[PRIVATE if a == WATCHED else a for a in args]) == (0xC00000EF, "image")
    assert run.world.watched == {}


def test_a_huge_range_is_not_looked_at(source):
    source.add_region(Region(1 << 40, (1 << 40) + (4 << 30), "PAGE_READWRITE", watch=1), b"")
    run = start(source)
    assert written(run, 1 << 40, 4 << 30) == ask(run, "NtResetWriteWatch", SELF, 1 << 40, (1 << 30) + 1) == (0xC0000002, "unmodelled")
    assert written(run, 1 << 40, 1 << 30) == (0, "assumed", [])


def test_a_program_that_looks_for_its_own_writes():
    """The way debuggers are looked for: memory that nobody else should have written to."""
    (run,) = trace("""
    push rbx
    sub rsp, 0x80
    mov qword [rsp+0x50], 0
    mov qword [rsp+0x58], 0x4000
    mov r10, -1
    lea rdx, [rsp+0x50]
    xor r8d, r8d
    lea r9, [rsp+0x58]
    mov dword [rsp+0x28], 0x203000
    mov dword [rsp+0x30], 4
    mov eax, {NtAllocateVirtualMemory}
    syscall
    mov rbx, [rsp+0x50]
    mov byte [rbx+0x2004], 1
    mov qword [rsp+0x60], 4
    mov r10, -1
    mov edx, 1
    mov r8, rbx
    mov r9d, 0x4000
    lea rax, [rsp+0x70]
    mov [rsp+0x28], rax
    lea rax, [rsp+0x60]
    mov [rsp+0x30], rax
    lea rax, [rsp+0x68]
    mov [rsp+0x38], rax
    mov eax, {NtGetWriteWatch}
    syscall
    mov rax, [rsp+0x70]
    sub rax, rbx
    add rax, [rsp+0x60]
    mov [abs 0x400000], rax
    add rsp, 0x80
    pop rbx
    ret
    """)
    calls = [e for e in run.events if e.kind == "syscall"]
    assert [(e.name, e.result, e.basis) for e in calls] == [("NtAllocateVirtualMemory", "SUCCESS", "image"), ("NtGetWriteWatch", "SUCCESS", "assumed")]
    assert calls[1].detail.endswith("size=0x4000 written pages: 1")
    assert struct.unpack_from("<Q", run.final.pages[CONTEXT])[0] == 0x2001  # the third page, and only this one


ANSWER, RETURNED, LIMIT, FILLED = CONTEXT + 0xA00, CONTEXT + 0xA80, 0x7FFFFFFF0000, b"\xcc" * 0x90
RESERVED, IMAGE, DATA, SECTION, GUARD = (0x40000000 + 0x100000 * i for i in range(5))
EMPTY, NONE = 0x50000000, 0xFFFFFFFF  # nothing is there; no preferred node


@pytest.fixture
def regions(source):
    source.add_region(Region(RESERVED, RESERVED + 0x9000, "PAGE_READWRITE", kind=0x20000, commit=0x3000, node=1), b"r")
    source.add_region(Region(IMAGE, IMAGE + 0x5000, "PAGE_EXECUTE_WRITECOPY", False, "\\a.dll", kind=0x1000000, commit=0x2000), b"i")
    source.add_region(Region(DATA, DATA + 0x2000, "PAGE_READONLY", False, "\\a.nls", kind=0x40000, commit=0), b"d")
    source.add_region(Region(SECTION, SECTION + 0x3000, "PAGE_WRITECOPY", False, kind=0x8000000, commit=0x3000), b"s")
    source.add_region(Region(GUARD, GUARD + 0x1000, "PAGE_READWRITE|PAGE_GUARD", kind=0x20000, commit=0x1000), b"g")
    return start(source)


def region(run, address, length=48, buffer=ANSWER, returned=RETURNED, process=SELF, kind=3):
    """What NtQueryVirtualMemory answers about a region, and the bytes that it wrote."""
    run.write(ANSWER, FILLED)
    reply = ask(run, "NtQueryVirtualMemory", process, address, kind, buffer, length, returned)
    data = run.read(ANSWER, len(FILLED))
    if reply[0]:
        assert data == FILLED  # nothing is written if it fails, not even the size
        return reply
    size = number(run, RETURNED) if returned else data.index(b"\xcc" * 8)
    assert data[size : RETURNED - ANSWER] == FILLED[size : RETURNED - ANSWER]
    return (*reply, data[:size])


def about(*values, basis="image"):
    return 0, basis, struct.pack("<QIIQQQQ", *values)


@pytest.mark.parametrize("address, expected", [
    (RESERVED, about(RESERVED, 4, 0x20000, 0x9000, 0x3000, 0, 0)), (RESERVED + 0x8FFF, about(RESERVED, 4, 0x20000, 0x9000, 0x3000, 0, 0)),
    (IMAGE + 0x1234, about(IMAGE, 0x80, 0x1000000, 0x5000, 0x2000, 0, NONE)),
    (DATA, about(DATA, 2, 0x40000, 0x2000, 0, 0, NONE)),
    (SECTION, about(SECTION, 8, 0x8000000, 0x3000, 0x3000, 0, NONE)),
    (GUARD, about(GUARD, 0x104, 0x20000, 0x1000, 0x1000, 0, NONE)),
], ids=["reserved", "inside", "image", "data-file", "section", "guard"])  # fmt: skip
def test_a_region_is_what_its_vad_says(regions, address, expected):
    assert region(regions, address) == expected
    assert region(regions, address, returned=0) == expected


@pytest.mark.parametrize("length, size", [(24, 24), (31, 24), (32, 32), (39, 32), (40, 40), (47, 40), (48, 48), (0x80, 48)])
def test_a_short_buffer_gets_the_first_fields(regions, length, size):
    kind = 0x8000000 if size == 48 else 0x40000  # only the longest answer knows sections without a file
    assert region(regions, SECTION, length) == (0, "image", about(SECTION, 8, kind, 0x3000, 0x3000, 0, NONE)[2][:size])


def test_a_region_keeps_its_first_protection(regions):
    regions.write(OUT, struct.pack("<QQ", RESERVED + 0x1000, 0x1000))
    assert ask(regions, "NtProtectVirtualMemory", SELF, OUT, OUT + 8, 0x40, UNIT) == (0, "image")
    assert regions.protection(RESERVED + 0x1000) == 0x40
    for page in (0, 0x1000):  # the trace may have committed more, so the size is not certain any more
        assert region(regions, RESERVED + page) == about(RESERVED, 4, 0x20000, 0x9000, 0x3000, 0, 0, basis="assumed")
    assert region(regions, IMAGE)[1] == "image"  # that is not about other regions


@pytest.mark.parametrize("size, kind", [(0x1000, 0x4000), (0, 0x8000)], ids=["decommitted", "released"])
def test_a_freed_region_is_not_certain(regions, size, kind):
    regions.write(OUT, struct.pack("<QQ", RESERVED + (0x2000 if size else 0), size))
    assert ask(regions, "NtFreeVirtualMemory", SELF, OUT, OUT + 8, kind) == (0, "image")
    assert [region(regions, address)[1] for address in (RESERVED + 0x1000, IMAGE)] == ["assumed", "image"]


@pytest.mark.parametrize("known, kind, commit", [
    ({}, 0x20000, 0x2000), ({"kind": 0x20000}, 0x20000, 0x2000), ({"commit": 0x1000}, 0x20000, 0x2000),
    ({"private": False, "kind": 0x8000000}, 0x8000000, 0), ({"private": False, "path": "\\a.dll"}, 0x1000000, 0),
])  # fmt: skip
def test_what_the_image_does_not_say_is_assumed(source, known, kind, commit):
    source.add_region(Region(EMPTY, EMPTY + 0x2000, "PAGE_READWRITE", **known), b"")
    assert region(start(source), EMPTY) == about(EMPTY, 4, kind, 0x2000, commit, 0, NONE, basis="assumed")


def test_regions_of_the_trace(regions):
    own, view = allocated(regions, 0x3000), mapped(regions)
    regions.write(OUT, struct.pack("<QQ", own + 0x1000, 0x1000))
    ask(regions, "NtProtectVirtualMemory", SELF, OUT, OUT + 8, 0x20, UNIT)
    assert region(regions, own + 0x1234) == about(own, 4, 0x20000, 0x3000, 0x3000, 0, NONE, basis="assumed")
    assert region(regions, view + 0x1000) == about(view, 4, 0x40000, 0x2000, 0, 0, NONE, basis="assumed")
    regions.write(OUT, struct.pack("<QQ", own, 0))
    assert ask(regions, "NtFreeVirtualMemory", SELF, OUT, OUT + 8, 0x8000)[0] == 0
    assert [unmap(regions, address) for address in (view, SECTION)] == [DONE] * 2
    assert [region(regions, address) for address in (own, view, SECTION)] == [(0xC0000141, "image")] * 3
    assert allocated(regions, 0x1000, base=SECTION) == SECTION
    assert region(regions, SECTION) == about(SECTION, 4, 0x20000, 0x1000, 0x1000, 0, NONE, basis="assumed")
    allocated(regions, 0x20000, base=DATA - 0x10000)  # Windows would refuse this, so nothing about it is certain
    assert region(regions, DATA)[1] == "assumed"


UNKNOWN = 0xC0000002, "unmodelled"


@pytest.mark.parametrize("asked, expected", [
    ({"address": EMPTY}, 0xC0000141), ({"address": 0}, 0xC0000141), ({"address": LIMIT - 1}, 0xC0000141),
    ({"address": LIMIT}, 0xC000000D), ({"address": SELF}, 0xC000000D), ({"address": LIMIT, "process": 0x1234}, 0xC000000D),
    ({"length": 23, "address": SELF, "buffer": 0, "process": 0x1234}, 0xC0000004), ({"length": 0}, 0xC0000004), ({"length": 23, "buffer": ANSWER + 4}, 0xC0000004),
    ({"buffer": 0, "address": SELF}, 0xC0000005), ({"buffer": EMPTY}, 0xC0000005), ({"length": 0x1000}, 0xC0000005), ({"length": 1 << 63}, 0xC0000005),
    ({"returned": EMPTY, "address": SELF}, 0xC0000005), ({"returned": CONTEXT + 0xFF9}, 0xC0000005),
    ({"buffer": ANSWER + 4}, UNKNOWN), ({"process": 0x1234}, UNKNOWN), ({"address": LOST}, UNKNOWN), ({"length": LOST}, UNKNOWN), ({"kind": 7}, UNKNOWN),
], ids=str)  # fmt: skip
def test_no_answer_about_a_region(regions, asked, expected):
    assert region(regions, **{"address": RESERVED, **asked}) == (expected if expected == UNKNOWN else (expected, "image"))


def test_a_mapped_file_is_no_image(regions):
    """MemoryBasicInformation about the same memory."""
    kinds = {RESERVED: 0x20000, IMAGE: 0x1000000, DATA: 0x40000, SECTION: 0x40000, mapped(regions): 0x40000, allocated(regions, 0x1000): 0x20000}
    assert {address: struct.unpack_from("<I", region(regions, address, kind=0)[2], 40)[0] for address in kinds} == kinds
    assert struct.unpack_from("<I", region(regions, GUARD, kind=0)[2], 36)[0] == 0x104


# --- what is in a section that the trace made -------------------------------------------------------------

HANDLE, SIZE, START, NAMED, SIZE_OF_SECTION = CONTEXT + 0x100, CONTEXT + 0x108, CONTEXT + 0x110, CONTEXT + 0x200, 0x30000


def section(run, size=SIZE_OF_SECTION, attributes=0, kind=0x8000000, at=HANDLE):
    run.write(SIZE, struct.pack("<Q", size))
    assert ask(run, "NtCreateSection", at, 0xF001F, attributes, SIZE, 0x40, kind, 0) == DONE
    return number(run, at)


def view(run, handle, start=0, size=0, protection=4, process=SELF):
    """Where the new view is, or the answer if there is none."""
    run.write(OUT, struct.pack("<QQ", 0, size))
    run.write(START, struct.pack("<Q", start))
    reply = ask(run, "NtMapViewOfSection", handle, process, OUT, 0, 0, START, OUT + 8, 2, 0, protection)
    return number(run) if reply == DONE else reply


def test_a_section_keeps_what_was_written_to_it(source):
    """This is how CreateToolhelp32Snapshot hands its list over to Process32First."""
    run = start(source)
    handle = section(run, 0xB478)
    first = view(run, handle)
    assert (number(run, OUT + 8), run.read(first, 0xC000)) == (0xC000, bytes(0xC000))
    run.write(first + 0xFFE, b"list")
    assert unmap(run, first) == DONE and run.read(first, 1) is None
    second = view(run, handle)
    assert second != first and run.read(second + 0xFFE, 5) == b"list\0" and run.read(view(run, section(run)), 0x2000) == bytes(0x2000)
    run.write(second, bytes(0x2000))
    unmap(run, second)
    assert run.read(view(run, handle), 0x2000) == bytes(0x2000)


def test_a_section_is_there_as_long_as_somebody_has_it(source):
    run = start(source)
    first = view(run, section(run))
    run.write(first, b"kept")
    ask(run, "NtDuplicateObject", SELF, number(run, HANDLE), SELF, HANDLE + 0x20, 0, 0, 3)  # DUPLICATE_CLOSE_SOURCE
    unmap(run, first)
    copy = number(run, HANDLE + 0x20)
    second = view(run, copy)
    assert run.read(second, 4) == b"kept" and view(run, number(run, HANDLE)) == (0xC0000008, "image")
    ask(run, "NtClose", copy)
    assert run.read(second, 4) == b"kept" and len(run.world.sections()) == 1
    unmap(run, second)
    assert not run.world.sections() and not run.world.shared


def test_a_section_with_a_name(source):
    run, name = start(source), "\\Sessions\\1\\BaseNamedObjects\\Both".encode("utf-16-le")
    open_it = lambda: ask(run, "NtOpenSection", HANDLE + 0x20, 0xF001F, NAMED)  # noqa: E731
    for flags, again in ((0xC0, (0x40000000, "assumed")), (0x40, (0xC0000035, "image"))):  # with OBJ_OPENIF and without
        run.write(NAMED, struct.pack("<6Q", 48, 0, NAMED + 48, flags, 0, 0) + struct.pack("<HH4xQ", len(name), len(name), NAMED + 64) + name)
        assert open_it() == (0xC0000034, "assumed")
        first = view(run, section(run, attributes=NAMED))
        run.write(first, b"hello")
        ask(run, "NtClose", number(run, HANDLE))
        assert open_it() == DONE and run.read(view(run, number(run, HANDLE + 0x20)), 5) == b"hello"
        assert ask(run, "NtCreateSection", OUT + 0x20, 0xF001F, NAMED, SIZE, 4, 0x8000000, 0) == again
        if again[0] == 0x40000000:
            assert run.read(view(run, number(run, OUT + 0x20) | 1), 5) == b"hello"  # the lowest bits do not count
        for handle in [h for h, known in run.world.handles.items() if known.kind == "section"]:
            ask(run, "NtClose", handle)
        for base in list(run.world.shared):
            unmap(run, base)
        assert open_it() == (0xC0000034, "assumed")


def test_a_part_of_a_section(source):
    run = start(source)
    handle = section(run)
    part = view(run, handle, 0x10000, 0x1800)
    assert number(run, OUT + 8) == 0x2000 and run.world.allocations[part][0] == 0x2000
    run.write(part + 0x1000, b"part")
    whole = view(run, handle)
    assert run.read(whole + 0x11000, 4) == run.read(view(run, handle, 0x10000), 0x1004)[-4:] == b"part"
    assert run.read(view(run, handle, 0x20000), 4) == bytes(4)
    for start_, size, status in ((0x1000, 0, 0xC0000220), (0x30000, 0, 0xC000001F), (0x20000, 0x10001, 0xC000001F), (1 << 63, 0, 0xC000001F)):
        assert view(run, handle, start_, size) == (status, "image")


def test_two_views_at_one_time(source):
    """What is written to one of them is in the other one as soon as a view comes or goes, not before."""
    run = start(source)
    handle = section(run)
    first, second = view(run, handle), view(run, handle, protection=2)
    run.write(first, b"one")
    assert run.read(second, 3) == bytes(3)
    private = view(run, handle, protection=8)  # PAGE_WRITECOPY
    assert run.read(second, 3) == run.read(private, 3) == b"one"
    run.write(private, b"own"), run.write(first + 8, b"left"), run.write(second + 16, b"right"), run.write(second, b"t")
    unmap(run, private)
    assert run.read(first, 32) == run.read(second, 32) == b"tne".ljust(8, b"\0") + b"left".ljust(8, b"\0") + b"right".ljust(16, b"\0")


def test_an_image_is_not_shared(source):
    run = start(source)
    handle = section(run, kind=0x1000000)
    first = view(run, handle)
    run.write(first, b"own")
    assert run.read(view(run, handle), 3) == bytes(3)
    unmap(run, first)
    assert run.read(view(run, handle), 3) == bytes(3)


def test_too_much_to_be_kept(source, monkeypatch):
    """A view that is empty although something was written to the section is not called a success."""
    run, unknown = start(source), (0xC0000002, "unmodelled")
    monkeypatch.setattr(memory, "KEPT", 3)
    monkeypatch.setattr(memory, "KEPT_IN_ALL", 6)
    one, two, three = section(run, at=OUT + 0x20), section(run, at=OUT + 0x28), section(run)
    for handle, pages, expected in ((one, 3, True), (two, 2, True), (three, 2, False)):  # the third one is over the limit of all
        base = view(run, handle)
        run.write(base, b"\1".ljust(0x1000, b"\0") * pages)
        unmap(run, base)
        again = view(run, handle)
        assert run.read(again, 1) == b"\1" if expected else again == unknown
    reply = kernel.answer(kernel.Call("NtMapViewOfSection", run, [three, SELF, OUT, 0, 0, 0, OUT + 8, 2, 0, 4, 0, 0]))
    assert "more was written to it than Thaw keeps" in reply.detail
    base = view(run, one)
    run.write(base + 0x3000, b"fourth page")
    assert view(run, one) == unknown and run.read(base + 0x3000, 6) == b"fourth" and unmap(run, base) == DONE
    base = view(run, two)
    run.write(base + 0x2000, b"there is room again")
    assert run.read(view(run, two) + 0x2000, 5) == b"there"


def test_each_branch_has_its_own_sections(source):
    run = start(source)
    handle = section(run)
    base = view(run, handle)
    run.write(base, b"before"), unmap(run, base)
    base = view(run, handle)
    run.write(base, bytes(6))
    run.write(base + 0x1000, b"both"), run.write(base + 0x2000, b"gone")
    unmap(run, view(run, handle)), run.write(base + 0x2000, bytes(4))
    other = engine.Engine(run.process, run.snapshot())
    assert other.read(base + 0x2000, 4) == bytes(4)
    run.write(base, b"run"), other.write(base + 0x1000, b"else")
    assert [unmap(each, base) for each in (run, other)] == [DONE] * 2
    views = [(each, view(each, handle)) for each in (run, other)]
    assert [(each.read(at, 6), each.read(at + 0x1000, 4)) for each, at in views] == [(b"run\0\0\0", b"both"), (bytes(6), b"else")]


def test_code_for_another_process(source):
    """The program writes it to its own view.  The other process gets one that can be executed, before that or after it."""
    for early in (True, False):
        run = start(source)
        run.write(OUT + 0x10, struct.pack("<QQ", 1000, 0))
        assert ask(run, "NtOpenProcess", HANDLE + 0x20, 0x1FFFFF, OUT + 0x20, OUT + 0x10)[0] == 0
        handle, other = section(run), number(run, HANDLE + 0x20)
        call = kernel.Call("NtMapViewOfSection", run, [handle, other, OUT + 0x30, 0, 0, 0, OUT + 0x38, 2, 0, 0x20, 0, 0])
        ours = view(run, handle)
        early_reply = kernel.answer(call) if early else None
        run.write(ours, b"\xc3code")
        if early:
            assert early_reply.data is None and unmap(run, ours) == DONE
            assert [(a.kind, a.target, a.data) for a in run.artifacts] == [("code", hex(ours), b"\xc3code")]
        else:
            unmap(run, ours)
            reply = kernel.answer(call)
            assert (reply.status, reply.target, reply.data, reply.data_kind) == (0, "pid 1000", b"\xc3code", "remote-memory") and not run.artifacts
            for new in (b"", b"\xcc"):  # what the other process got is not shown again, only what is new
                ours = view(run, handle)
                run.write(ours + 6, new)
                unmap(run, ours)
                assert [a.data for a in run.artifacts] == ([b"\xc3code\0\xcc"] if new else [])
            ours = view(run, handle)
            run.write(ours + 0x2000, b"far")
            assert kernel.answer(call).data == b"\xc3code\0\xcc".ljust(0x2000, b"\0") + b"far"
            unmap(run, ours)
        assert not run.world.views and not run.world.shared


def test_a_lot_of_code_for_another_process(source, monkeypatch):
    """It is more than Thaw keeps, but the other process has its view all the same.  The program goes on and starts it."""
    monkeypatch.setattr(memory, "KEPT", 1)
    run = start(source)
    run.write(OUT + 0x10, struct.pack("<QQ", 1000, 0))
    ask(run, "NtOpenProcess", HANDLE + 0x20, 0x1FFFFF, OUT + 0x20, OUT + 0x10)
    handle, code = section(run), b"\xc3".ljust(0x1000, b"\0") + b"\xcc"
    ours = view(run, handle)
    run.write(ours, code)
    reply = kernel.answer(kernel.Call("NtMapViewOfSection", run, [handle, number(run, HANDLE + 0x20), OUT + 0x30, 0, 0, 0, OUT + 0x38, 2, 0, 0x20, 0, 0]))
    assert (reply.status, reply.basis, reply.data) == (0, "assumed", None) and reply.detail.endswith("than Thaw keeps")
    unmap(run, ours)
    assert [(a.kind, a.data) for a in run.artifacts] == [("code", code)]
    assert view(run, handle) == (0xC0000002, "unmodelled")


WALK = """
    push rbx
    sub rsp, 0xA0
    mov qword [rsp+0x90], 0x5000
    lea r10, [rsp+0x80]
    mov edx, 0xF001F
    xor r8d, r8d
    lea r9, [rsp+0x90]
    mov qword [rsp+0x28], 4
    mov qword [rsp+0x30], 0x8000000
    mov qword [rsp+0x38], 0
    mov eax, {{NtCreateSection}}
    syscall
    next:
    mov r10, [rsp+0x80]
    mov rdx, -1
    lea r8, [rsp+0x88]
    xor r9d, r9d
    mov [r8], r9
    mov [rsp+0x90], r9
    mov [rsp+0x28], r9
    mov [rsp+0x30], r9
    lea rax, [rsp+0x90]
    mov [rsp+0x38], rax
    mov qword [rsp+0x40], 2
    mov [rsp+0x48], r9
    mov qword [rsp+0x50], 4
    mov eax, {{NtMapViewOfSection}}
    syscall
    mov rdx, [rsp+0x88]
    inc dword [rdx+0x4000]
    mov ebx, [rdx+0x4000]
    mov r10, -1
    mov eax, {{NtUnmapViewOfSection}}
    syscall
    cmp ebx, {last}
    jne next
    mov eax, {{NtTestAlert}}
    syscall
    add rsp, 0xA0
    pop rbx
    ret"""


HEAD, BODY = WALK[: WALK.index("    next:")], WALK[WALK.index("    next:") : WALK.index("    mov rdx, [rsp+0x88]")]
STAY = (HEAD + BODY + "mov rdx, [rsp+0x88]\n inc dword [rdx]\n jmp next").format()


def test_a_long_list_in_a_section_does_not_use_up_the_limit():
    """Process32Next maps the list and takes it away again for every process."""
    (base,) = trace(WALK.format(last=100), engine.Limits(syscalls=10))
    assert base.stop == "thread function returned" and base.events[-2].name == "NtTestAlert" and len(base.events) == 203
    (endless,) = trace(WALK.format(last=0), engine.Limits(syscalls=10, events=300))
    assert endless.stop == "event limit reached" and len(endless.events) == 301
    code = WALK.format(last=0).replace("    cmp ebx", "    mov eax, {NtTestAlert}\n    syscall\n    cmp ebx")
    (others,) = trace(code, engine.Limits(syscalls=10))
    assert others.stop == "event limit reached" and [e.name for e in others.events].count("NtTestAlert") == 8  # and a section, and a view that is still there


def test_views_that_stay_count():
    """Every one of them makes the next one slower."""
    (base,) = trace(STAY, engine.Limits(syscalls=20))
    assert base.stop == "event limit reached" and len(base.events) == 21


def test_views_do_not_outlast_the_time_limit():
    """There is hardly any code in between, and the time is otherwise looked at once in 4096 blocks."""
    (base,) = trace(WALK.format(last=0), engine.Limits(seconds=0))
    assert base.stop == "time limit reached" and len(base.events) < 5
