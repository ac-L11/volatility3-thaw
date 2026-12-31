"""Programs that unpacked other code over their own, where a file seems to account for it."""
import shutil
import struct
from types import SimpleNamespace

import fakewin
import pytest
from fakewin import INJECTED, KERNEL32, PAGE
from test_plugin import TABLES, run
from test_running import cpu, found, plugin  # noqa: F401
from thawcore import engine, pe, source
from thawcore.source import Module, Region

FILE, BASE, TABLE = "\\Users\\lab\\Packed.exe", 0x400000, 0xFFFF_9A00_0000_1000
REMARK = "packed.exe was changed in memory (16 executable pages)"
NX = 1 << 63

# --- what a page table entry says -----------------------------------------------------------------


@pytest.fixture(autouse=True)
def parts(monkeypatch):
    import thaw

    for name, module in (("source", source), ("pe", pe)):
        monkeypatch.setattr(thaw, name, module, raising=False)  # outside of Volatility they are not found


def source_of(entries, shared=lambda page: 0, moved=lambda base: False):
    """The plugin's view of a process with one module.  ``entries``: number of a page -> its entry, or (entry, bits left).
    ``shared``: the same -> the entry that all processes share, None if it is not in the image."""
    import thaw
    from volatility3.framework import exceptions

    def translate(address):
        entry = entries.get(address - BASE >> 12, 0)
        if entry is None:
            raise exceptions.PagedInvalidAddressException("layer", address, 21, 0, "no page table")
        return entry if isinstance(entry, tuple) else (entry, 11)

    def read(address, length):
        entry = shared(address - TABLE >> 3)
        if entry is None:
            raise exceptions.PagedInvalidAddressException("layer", address, 12, 0, "paged out")
        return struct.pack("<Q", entry)

    region = Region(BASE, BASE + 32 * PAGE, "PAGE_EXECUTE_WRITECOPY", False, FILE, (TABLE, TABLE + 8 * 30))
    known = {"regions": [region], "modules": [Module(BASE, 32 * PAGE, "packed.exe")]}
    layer = SimpleNamespace(_translate_entry=translate, read=read)
    kind = type("Both", (thaw.VolatilitySource, source.Source), {})  # as inside of Volatility
    src = kind(layer, None, 0, None, lambda *_: None, lambda *_: None, **known)
    src.moved = moved
    return src


@pytest.mark.parametrize("entry, shared, expected", [
    (0x7025, 0x8121, True), (0x7025, 0x7121, False),  # in use: the page of the file, or another one
    (0x7025, 0x8860, True), (0x7025, 0x7860, False), (0x7025, 0, True),  # the shared entry is not in use, or not in memory
    (0x7025, None, False),  # nobody can tell
    (0x7025 | NX, 0x8121, False),  # data
    (0x7860, 0x8121, True), (0x7820, 0x8121, False),  # out of the working set, the second one is data
    (0x1234_0000_0060, 0x8121, True), (0x1234_0000_0080, 0x8121, False),  # in a page file
    (0xFFFF_FFFF_0000_0460, 0x8121, False), (0x8A00_1234_5678_0460, 0x8121, False),  # names the shared entry
    (0, 0x8121, False), (0x60, 0x8121, False),  # never touched
    ((0x70E7, 20), 0x8121, False), ((0x70E0, 20), 0x8121, False),  # 2 MB, and a page table that is not there
    (None, 0x8121, False),
])  # fmt: skip
def test_which_pages_are_changed(entry, shared, expected):
    asked = []
    src = source_of({3: entry}, lambda page: asked.append(page) or shared)
    assert src._is_changed(BASE + 3 * PAGE) is expected
    assert set(asked) <= {3}
    asked.clear()
    assert src._is_changed(BASE + 3 * PAGE) is expected and not asked  # it is remembered


@pytest.mark.parametrize("shared, owner, used", [
    (0x8860, TABLE + 24, "page"), (0x8860, TABLE + 32, None), (0x8860, None, None),  # in transition
    (0x8121, TABLE + 24, "page"), (0x8121, TABLE + 32, None), (0x8121, None, None),  # in use
    (0x8860, 0, None),  # still being read from the disk
    (0x8460, TABLE + 24, "borrowed"), (0x8460, 0, "borrowed"),  # not in memory
])  # fmt: skip
def test_page_behind_a_shared_entry(shared, owner, used):
    """What the kernel does not confirm is not taken from another process either: it is the same page there."""
    src, page = source_of({3: None}, lambda page: shared), BASE + 3 * PAGE
    src._layer.minimum_address = 0
    src._physical = SimpleNamespace(read=lambda physical, length: "page" if (physical, length) == (0x8000, PAGE) else "")
    src._owner, src._borrow = {0x8000: owner}.get, lambda module, address: "borrowed"
    assert src.load_page(page) == (used, source.PRESENT if used else source.SWAPPED)


@pytest.mark.parametrize("entry, owner, used", [
    (0x8860, 0, None), (0x8860, TABLE, "page"), (0x8860, None, "page"),  # in transition: still being read, there, not known
    (0x8025, 0, "page"),  # in use, so it is there, and the kernel is not asked
])  # fmt: skip
def test_page_of_the_process_itself(entry, owner, used):
    """What is in it before Windows has read it is not taken from the file either: the process has changed this page."""
    src, asked = source_of({3: entry}, lambda page: 0x9860), []
    src._layer.minimum_address, src._layer.translate = 0, lambda address: (0x8000 + address % PAGE, "memory")
    src._layer.read = lambda address, length: "page"
    src._owner, src._borrow = lambda physical: asked.append(physical) or owner, lambda module, address: "borrowed"
    assert src.load_page(BASE + 3 * PAGE) == (used, source.PRESENT if used else source.SWAPPED)
    assert asked == [0x8000] * (not entry & 1)


def test_pages_that_have_no_shared_entry():
    """Windows 11 adds one to the end of an image, which is not in the table of the VAD."""
    assert source_of({30: 0x7025})._is_changed(BASE + 30 * PAGE) is True
    assert source_of({31: 0x7025})._is_changed(BASE + 31 * PAGE) is False
    src = source_of({3: 0x7025})
    src._pte_mask = None  # then no such entry can be read
    assert src._is_changed(BASE + 3 * PAGE) is False


def test_pages_are_counted_for_their_module():
    entries = {page: 0x1025 + (page << 12) for page in range(32)}
    first = lambda count: lambda page: 0 if page < count else entries[page]  # noqa: E731
    asked = []
    src = source_of(entries, first(16), lambda base: asked.append(base))
    assert src.rewritten(BASE + 5 * PAGE + 0x123) == src.rewritten(BASE) == 16
    assert src.rewritten(BASE + 25 * PAGE) == 0  # this code is as it was in the file
    assert src.rewritten(BASE - PAGE) == src.rewritten(BASE + 32 * PAGE) == 0
    assert asked == [BASE]
    assert source_of(entries, first(15)).rewritten(BASE) == 0  # a few functions were hooked
    assert source_of(entries, first(32), lambda base: True).rewritten(BASE) == 0  # ntdll did it
    assert source_of(entries, first(32), None).rewritten(BASE) == 0  # a protected process
    calls = []
    src = source_of(entries, lambda page: calls.append(page) or entries[page])
    assert src.rewritten(BASE) == 0 and len(calls) == 1  # the others are only looked at when it matters


def test_one_page_of_the_program_itself_is_enough():
    entries = {page: 0x1025 + (page << 12) for page in range(32)}
    first = lambda count: lambda page: 0 if page < count else entries[page]  # noqa: E731
    for program, count, more, expected in (
        (BASE, 1, {}, 1), (BASE, 15, {}, 15), (BASE, 0, {}, 0), (BASE, 1, {"moved": lambda base: True}, 0), (BASE, 1, {"moved": None}, 0),
        (BASE + PAGE, 15, {}, 0), (0, 15, {}, 0), (BASE + PAGE, 16, {}, 16),
    ):  # fmt: skip
        src = source_of(entries, first(count), **more)
        src.program = program
        assert src.rewritten(BASE) == expected
        assert src.rewritten(BASE + 20 * PAGE) == 0  # this code is as it was in the file


def test_damaged_range():
    """The end of a range can be anywhere if the image is damaged.  To look at all pages up to there can take hours, and all memory."""
    asked = []
    for size, expected in ((32 * PAGE, 16), ((1 << 32) + PAGE, 0)):
        src = source_of({page: 0x5860 for page in range(16)}, moved=lambda base: asked.append(base))
        src.modules = [Module(BASE, size, "packed.exe")]
        assert src.rewritten(BASE) == expected
    assert asked == [BASE]


def test_which_programs_are_left_alone():
    import thaw
    from volatility3.framework.exceptions import InvalidAddressException

    def gone():
        raise InvalidAddressException("primary", 0x1000, "paged out")

    for kind, expected in ((2, True), (1, True), (0, False)):  # protected, "light", an ordinary process
        assert thaw.Thaw._is_protected(SimpleNamespace(Protection=SimpleNamespace(Type=kind))) is expected
    assert thaw.Thaw._is_protected(SimpleNamespace()) is True  # an older Windows does not say it

    def view(start, based):
        area = SimpleNamespace(ControlArea=SimpleNamespace(Segment=SimpleNamespace(BasedAddress=based)))
        return SimpleNamespace(get_start=lambda: start, Subsection=area)

    views = [SimpleNamespace(get_start=lambda: 0x10000), SimpleNamespace(get_start=gone), view(0x20000, 0x90000), view(0x30000, 0x30000)]
    process = SimpleNamespace(get_vad_root=lambda: SimpleNamespace(traverse=lambda: views))
    assert [thaw.Thaw._is_moved(process, base) for base in (0x20000, 0x30000)] == [True, False]
    assert thaw.Thaw._is_moved(process, 0x10000) is thaw.Thaw._is_moved(process, 0x40000) is True  # nobody can tell


# --- choosing threads --------------------------------------------------------------------------------


def packed(count=16, first=0):
    """The injected code of the tests is a program from a file.  It has written to ``count`` of its pages, from ``first`` on."""
    process = fakewin.FakeProcess(b"\xc3" * 32 * PAGE)
    region = process.region_at(INJECTED)
    region.private, region.path = False, FILE
    process.modules.append(Module(INJECTED, 32 * PAGE, "packed.exe"))
    changed = range(first, first + count)
    process.rewritten = lambda address: count if INJECTED <= address < region.end and address - INJECTED >> 12 in changed else 0
    return process


def test_enough_pages_and_the_thread_is_on_one(plugin):  # noqa: F811
    note = cpu(rip=INJECTED + 9)
    ((_, state, first),) = found(plugin, packed(), note)
    assert (first.name, first.target) == ("resume", "packed.exe+0x9")
    assert first.detail == f"called from {INJECTED + 9:#x}, running on CPU 0, all registers from its VBCPU note, {REMARK}"
    assert found(plugin, packed(first=1), note) == []
    ((_, _, first),) = found(plugin, packed(first=1), note, tid=5000)
    assert first.detail == "running on CPU 0, all registers from its VBCPU note"


def test_start_in_changed_code(plugin):  # noqa: F811
    library = cpu(rip=KERNEL32 + 0x1000)
    ((_, _, first),) = found(plugin, packed(), library, begin=INJECTED)
    assert first.detail == f"running on CPU 0, all registers from its VBCPU note, {REMARK}"
    ((_, _, first),) = found(plugin, packed(), library, begin=INJECTED, fresh=True)
    assert (first.target, first.detail) == ("packed.exe+0x0", f"start address, unknown argument, {REMARK}")


def test_remark_replaces_the_excuse_of_a_compiler(plugin):  # noqa: F811
    process = packed()
    process.modules.append(Module(0x7FFA_4000_0000, 0x1000, "clr.dll"))
    ((_, _, first),) = found(plugin, process, cpu(rip=INJECTED + 9))
    assert first.detail.endswith(REMARK) and "clr.dll" not in first.detail


@pytest.mark.parametrize("changed", [True, False])
def test_calls_of_changed_code(changed):
    """What it asks of Windows is shown as for other hidden code, and a function whose code is missing is no end."""
    process = fakewin.FakeProcess(b"\xc3")
    process = fakewin.FakeProcess(fakewin.asm(f"""
    org {INJECTED:#x}
    sub rsp, 0x28
    mov ecx, 5
    mov rax, {process.kernel32['Sleep']:#x}
    call rax
    mov rax, {process.kernel32['PagedOut']:#x}
    call rax
    add rsp, 0x28
    ret"""))
    region = process.region_at(INJECTED)
    region.private, region.path = False, FILE
    process.modules.append(Module(INJECTED, PAGE, "packed.exe"))
    process.program, process.rewritten = INJECTED, lambda address: int(changed and region.start <= address < region.end)
    run = engine.Engine(engine.Process(process), engine.State(process.start())).run()
    events = [(event.kind, event.name, event.caller) for event in run.events]
    if changed:
        first, second = f"{INJECTED + 21:#x}", f"{INJECTED + 33:#x}"
        assert events == [("api", "kernel32.dll!Sleep", first), ("syscall", "NtDelayExecution", first), ("api", "kernel32.dll!PagedOut", second),
                          ("stop", "thread function returned", "")]  # fmt: skip
    else:
        assert events[:1] == [("syscall", "NtDelayExecution", "library")] and "is paged out" in events[1][1] and len(events) == 2


def test_libraries_that_were_written_anew():
    """Hidden code does this to get rid of hooks.  They are libraries nevertheless: its system calls do not become direct ones."""
    process = fakewin.FakeProcess(b"\xc3")
    process = fakewin.FakeProcess(fakewin.asm(f"""
    org {INJECTED:#x}
    sub rsp, 0x28
    mov ecx, 5
    mov rax, {process.kernel32['Sleep']:#x}
    call rax
    mov rax, {process.kernel32['PagedOut']:#x}
    call rax
    add rsp, 0x28
    ret"""))
    trace = lambda: engine.Engine(engine.Process(process), engine.State(process.start())).run().events  # noqa: E731
    before = trace()
    process.rewritten = lambda address: 300 * (process.module_at(address) is not None)
    assert [event.origin for event in before if event.kind == "syscall"] == ["ntdll"] and trace() == before


def test_deleted_file_comes_first():
    """Of such a program there is no file to compare with, and it is no module."""
    import thaw

    process = fakewin.FakeProcess(b"\xc3" * 64)
    region = process.region_at(INJECTED)
    region.private, region.path, region.deleted = False, FILE, True
    assert thaw.Thaw._is_suspicious(process, INJECTED)
    assert thaw.Thaw._remark(process, INJECTED) == ", code from a deleted file (packed.exe)"
    assert thaw.Thaw._remark(process, 0, 0) == ""


def test_callback_in_changed_code():
    import thaw

    self = thaw.Thaw.__new__(thaw.Thaw)
    self._exports = {}
    assert self._why_suspicious(packed(), INJECTED) == f", {REMARK}"
    assert self._why_suspicious(packed(first=1), INJECTED) is None


# --- with Volatility ------------------------------------------------------------------------------------

pages = dict.fromkeys(range(12))  # in use
pages.update({12: 0x5860, 13: 0x5860, 14: 0x1234_0000_0060, 15: 0x1234_0000_0060})  # out of the working set, two of them on the disk


@pytest.mark.skipif(not TABLES or not shutil.which("vol"), reason="THAW_ISF or vol missing")
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_program_that_changed_itself(tmp_path, isf):
    import make_image

    image, _ = make_image.make(isf, "PAGE_EXECUTE_WRITECOPY", file=FILE, copied=pages)
    base, branch = run(tmp_path, isf, image, "windows.thaw")
    assert base["TID"] == 5000 and base["Detail"].startswith("waiting in NtDelayExecution, called from 0x")
    assert base["Detail"].endswith(f"all registers recovered, {REMARK}")
    calls = [c["Call"] for c in branch["__children"] if c["Type"] == "syscall"]
    assert calls[:6] == ["NtReadFile", "NtClose", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateFile", "NtWriteFile"]


@pytest.mark.skipif(not TABLES or not shutil.which("vol"), reason="THAW_ISF or vol missing")
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_program_with_one_changed_page(tmp_path, isf):
    """A system program that was started to hide other code in it.  The PEB, which that code can change, says nothing here."""
    import make_image

    image, _ = make_image.make(isf, "PAGE_EXECUTE_WRITECOPY", file=FILE, copied={0: None}, program=INJECTED)
    base = run(tmp_path, isf, image, "windows.thaw")[0]
    assert base["TID"] == 5000 and base["Detail"].endswith("all registers recovered, packed.exe was changed in memory (1 executable page)")


@pytest.mark.skipif(not TABLES or not shutil.which("vol"), reason="THAW_ISF or vol missing")
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
@pytest.mark.parametrize("change", [
    {"copied": {page: entry for page, entry in pages.items() if page != 5}},  # one less
    {"copied": {page + 1: entry for page, entry in pages.items()}},  # the thread is not on any of them
    {"based": INJECTED + 0x10000},  # a DLL whose place was taken, so that ntdll had to change its code
    {"level": 0x52},  # sppsvc.exe, which decrypts its own code
    {"copied": {5: None}, "program": INJECTED},  # SppExtComObj.Exe, which does so as well: no thread is on that page
    {"copied": {0: None}, "program": INJECTED, "level": 0x52},
    {"copied": {0: None}, "program": INJECTED, "based": INJECTED + 0x10000},
    {"copied": {0: None}, "program": KERNEL32},  # a DLL with a hook
], ids=["15 pages", "other pages", "moved", "protected", "other page", "protected program", "moved program", "hook"])  # fmt: skip
def test_healthy_programs(tmp_path, isf, change):
    import make_image

    image, _ = make_image.make(isf, "PAGE_EXECUTE_WRITECOPY", file=FILE, **{"copied": pages, **change})
    assert run(tmp_path, isf, image, "windows.thaw") == []
