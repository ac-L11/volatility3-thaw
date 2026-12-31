"""Run the plugin with the real `vol` command on images built for real kernels.

Set THAW_ISF to a folder with ntkrnlmp symbol tables (*.json.xz) of Windows 10 or later, for example some of
symbols/windows/ntkrnlmp.pdb from https://github.com/JPCERTCC/Windows-Symbol-Tables
"""
import errno
import json
import lzma
import os
import shutil
import struct
import subprocess
import uuid
from http.client import BadStatusLine
from pathlib import Path
from types import SimpleNamespace

import fakewin
import pytest

TABLES = sorted(Path(os.environ.get("THAW_ISF", "/nonexistent")).glob("*.json.xz"))
PLUGINS = Path(__file__).parents[1] / "plugins"
CHANGED_GUID = b"symbols of tests".hex().upper()
pytestmark = pytest.mark.skipif(not TABLES or not shutil.which("vol"), reason="THAW_ISF or vol missing")


def run(folder: Path, isf: Path, image: bytes, *arguments, ntdll=None):
    store = folder / "symbols" / "windows" / "ntkrnlmp.pdb"
    store.mkdir(parents=True, exist_ok=True)
    shutil.copy(isf, store)
    if ntdll:
        table = folder / "symbols" / "windows" / "ntdll.pdb" / f"{fakewin.NTDLL_GUID}-1.json"
        table.parent.mkdir(exist_ok=True)
        table.write_text(json.dumps(ntdll))
    (folder / "cache").mkdir(exist_ok=True)
    (folder / "image.raw").write_bytes(image)
    done = subprocess.run(["vol", "-q", "--offline", "-r", "json", "-o", folder, "--cache-path", folder / "cache", "-p", PLUGINS, "-s", folder / "symbols",
                           "-f", folder / "image.raw", *arguments], capture_output=True, text=True, timeout=300)  # fmt: skip
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout[done.stdout.index("[") :])


def changed_symbols(folder: Path, table: dict, image: bytes = b""):
    """(file with symbols that a test has changed, the image that needs them).

    No Windows has their GUID.  Volatility may know the right ones of this kernel as well, from its own folder or that
    of the user, and with the same GUID it would take either."""
    pdb = table["metadata"]["windows"]["pdb"]
    image = image.replace(uuid.UUID(pdb["GUID"]).bytes_le, uuid.UUID(CHANGED_GUID).bytes_le)
    pdb["GUID"], file = CHANGED_GUID, folder / f"{CHANGED_GUID}-1.json.xz"
    file.write_bytes(lzma.compress(json.dumps(table).encode(), preset=0))
    return file, image


@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
@pytest.mark.parametrize("protection", ["PAGE_EXECUTE_READ", "PAGE_READWRITE"])
def test_frozen_demo(tmp_path, isf, protection):
    """PAGE_READWRITE: the VAD hides that the page became executable, the PTE does not."""
    import make_image

    image, _ = make_image.make(isf, protection)
    base, branch = run(tmp_path, isf, image, "windows.thaw", "--dump")
    assert (base["PID"], base["Process"], base["TID"]) == (4320, "demo.exe", 5000)
    assert "waiting in NtDelayExecution" in base["Detail"] and "all registers recovered" in base["Detail"]
    assert branch["Type"] == "what-if" and "file exists" in branch["Detail"]
    calls = [c["Call"] for c in branch["__children"] if c["Type"] == "syscall"]
    assert calls[:6] == ["NtReadFile", "NtClose", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateFile", "NtWriteFile"]
    assert all(c["Origin"] == "direct" for c in branch["__children"][:6])
    assert sorted(p.read_bytes() for p in tmp_path.glob("*.dmp")) == [b"Thaw demo: second stage ran\r\n", bytes.fromhex("b8d2040000c3")]


def test_options(tmp_path):
    import make_image

    image, _ = make_image.make(TABLES[-1])
    fresh = run(tmp_path, TABLES[-1], image, "windows.thaw", "--fresh", "--branches", "0")
    assert len(fresh) == 1 and fresh[0]["Call"] == "start"
    entry = run(tmp_path, TABLES[-1], image, "windows.thaw", "--pid", "1000", "--entry", str(0x7FFA10000000 + 0x1000), "--branches", "0")
    assert entry == []  # explorer.exe has no thread to borrow in this image
    assert run(tmp_path, TABLES[-1], image, "windows.thaw", "--pid", "1000") == []
    assert run(tmp_path, TABLES[-1], image, "windows.thaw", "--symbols-only") == []


@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_timer_without_a_thread(tmp_path, isf):
    import make_image

    image, _ = make_image.make(isf, timer=True)
    rows = run(tmp_path, isf, image, "windows.thaw", "--dump", ntdll=fakewin.ntdll_symbols())
    assert [r["TID"] for r in rows] == [5000, 5000, 0]
    start, calls = rows[-1], rows[-1]["__children"]
    assert start["Call"] == "timer callback" and start["Target"] == hex(fakewin.TIMER_CODE)
    assert start["Detail"] == "registered in the thread pool, has no thread, due in 90 s"
    assert [c["Call"] for c in calls if c["Type"] == "syscall"] == ["NtCreateFile", "NtWriteFile", "NtClose"]
    assert calls[-2]["Call"] == "thread function returned"
    assert b"Thaw demo: timer fired\r\n" in [p.read_bytes() for p in tmp_path.glob("*.dmp")]
    # Without symbols for ntdll everything else still works
    assert [r["TID"] for r in run(tmp_path / "again", isf, image, "windows.thaw")] == [5000, 5000]


def test_row_names_the_file_that_holds_its_data(tmp_path):
    """A file name that is taken gets a number, and the row must show the name with the number."""
    import make_image

    image, _ = make_image.make(TABLES[-1], timer=True)
    taken = tmp_path / "pid.4320.tid.0.base.1.file.dmp"
    taken.write_bytes(b"another callback")
    callback = run(tmp_path, TABLES[-1], image, "windows.thaw", "--dump", ntdll=fakewin.ntdll_symbols())[-1]
    (row,) = [r for r in callback["__children"] if r["Type"] == "artifact"]
    assert (tmp_path / row["Result"]).read_bytes() == b"Thaw demo: timer fired\r\n"
    assert taken.read_bytes() == b"another callback"


@pytest.mark.parametrize("newer", [False, True])
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_pages_that_were_written_before_the_image(tmp_path, isf, newer):
    import make_image

    table = json.load(lzma.open(isf))
    known = {"_MM_PRIVATE_VAD_FLAGS", "_MI_VAD_EVENT_BLOCK"} <= table["user_types"].keys()
    fields = table["user_types"]["_MMVAD_SHORT"]["fields"]
    if newer and known and "EventList" in fields:  # where Windows 11 has the list of events
        fields["u5"] = {"offset": fields["EventList"]["offset"], "type": {"kind": "union", "name": "_U5"}}
        table["user_types"]["_U5"] = {"kind": "union", "size": 8, "fields": {"EventList": {**fields.pop("EventList"), "offset": 0}}}
        isf, _ = changed_symbols(tmp_path, table)
    image, _ = make_image.make(isf, watch=True)
    (base,) = run(tmp_path, isf, image, "windows.thaw", "--branches", "0")
    asked = [c for c in base["__children"] if c["Call"] == "NtGetWriteWatch"]
    if not known:  # nothing in the image can be read, which is no reason to stop or to guess
        assert [c["Basis"] for c in asked] == ["unmodelled"] * 9
        return
    assert [c["Detail"][-1] for c in asked] == list("110100111"), asked
    assert [c["Basis"] for c in asked] == ["image", "image", "assumed", "image", "assumed", "assumed", "image", "image", "image"]


@pytest.mark.parametrize("newer", [False, True])
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_what_the_image_says_about_a_region(tmp_path, isf, newer):
    """The program writes what NtQueryVirtualMemory told it about four ranges to a file."""
    import make_image

    if newer:  # where Windows 11 has the number of committed pages
        table = json.load(lzma.open(isf))
        fields = table["user_types"]["_MMVAD_SHORT"]["fields"]
        fields["CommitCharge"] = {"offset": fields.pop("u1")["offset"], "type": {"kind": "base", "name": "unsigned long"}}
        isf, _ = changed_symbols(tmp_path, table)
    image, _ = make_image.make(isf, asks=True)
    (base,) = run(tmp_path, isf, image, "windows.thaw", "--branches", "0", "--dump")
    asked = [c for c in base["__children"] if c["Call"] == "NtQueryVirtualMemory"]
    assert [(c["Result"], c["Basis"]) for c in asked] == [("SUCCESS", "image")] * 4
    (data,) = [p.read_bytes() for p in tmp_path.glob("*.dmp")]
    assert [struct.unpack_from("<QIIQQQQ", data, at) for at in range(0, len(data), 48)] == [
        (0x20000000, 4, 0x20000, 0x9000, 0x3000, 0, 1),
        (0x20010000, 0x80, 0x1000000, 0x5000, 0x1000, 0, 0xFFFFFFFF),
        (0x20020000, 2, 0x40000, 0x2000, 0, 0, 0xFFFFFFFF),
        (0x20030000, 4, 0x8000000, 0x3000, 0, 0, 0xFFFFFFFF),
    ]


def charged(private=0, kind=0, file=0, pages=0, high=0, node=0, newer=False, core=True, **missing):
    """What the plugin reads of a VAD for MemoryRegionInformation."""
    flags = SimpleNamespace(VadType=kind, PreferredNode=node)
    fields = {"CommitCharge": pages} if newer else {"u1": SimpleNamespace(VadFlags1=SimpleNamespace(CommitCharge=pages))}
    fields = {"u": SimpleNamespace(VadFlags=flags), "CommitChargeHigh": high, **fields, **missing}
    short = SimpleNamespace(**{k: v for k, v in fields.items() if v is not None}, has_member=lambda name: name in fields)
    outer = SimpleNamespace(Core=short, has_member=lambda name: name == "Core") if core else short
    outer.Subsection = SimpleNamespace(ControlArea=SimpleNamespace(FilePointer=SimpleNamespace(Object=file)))
    outer.get_private_memory = lambda: private
    return outer


@pytest.mark.parametrize("fields, expected", [
    ({"private": 1, "core": False, "pages": 3}, (0x20000, 0x3000, 0)),
    ({"private": 1, "kind": 2, "node": 1}, (0x20000, 0, 1)),  # what kind it is only counts for shared memory
    ({"kind": 2, "file": 5, "pages": 2, "newer": True}, (0x1000000, 0x2000, 0)),
    ({"file": 5}, (0x40000, 0, 0)), ({"kind": 1}, (0x8000000, 0, 0)),
    ({"pages": 5, "high": 1}, (0x8000000, 0x80000005 << 12, 0)), ({"pages": 5, "high": 1, "newer": True}, (0x8000000, 0x100000005 << 12, 0)),
    ({"pages": 0x7FFFFFFC, "high": 15}, (0x8000000, 0x7FFFFFFFC << 12, 0)), ({"pages": 0x7FFFFFFD, "high": 15}, (0x8000000, 0, 0)),
    ({"pages": 0xFFFFFFFD, "high": 7, "newer": True}, (0x8000000, 0, 0)), ({"pages": 0xFFFFFFFC, "high": 7, "newer": True}, (0x8000000, 0x7FFFFFFFC << 12, 0)),
    ({"private": 1, "u1": SimpleNamespace()}, (0x20000, None, 0)), ({"file": 5, "CommitChargeHigh": None}, (0x40000, None, 0)),  # an older version of Windows
])  # fmt: skip
def test_what_windows_charges_for_a_region(monkeypatch, fields, expected):
    import thaw
    from thawcore import source

    monkeypatch.setattr(thaw, "source", source, raising=False)
    assert thaw.Thaw._charge(charged(**fields)) == expected


def test_a_region_whose_file_is_not_in_the_image(monkeypatch):
    import thaw
    from thawcore import source
    from volatility3.framework.exceptions import InvalidAddressException

    class Lost:
        @property
        def ControlArea(self):
            raise InvalidAddressException("primary", 0, "paged out")

    monkeypatch.setattr(thaw, "source", source, raising=False)
    outer = charged(pages=3)
    outer.Subsection = Lost()
    assert thaw.Thaw._charge(outer) == (0, None, 0)


def vad(watch=1, private=1, large=0, size=0, reason=4, buffer=0x5000, core=False, **missing):
    """What the plugin reads of a range of memory with MEM_WRITE_WATCH, and the kernel module with its events."""
    flags = SimpleNamespace(WriteWatch=watch, FixedLargePageSize=large, PageSize=size)
    node = SimpleNamespace(u=SimpleNamespace(**{"PrivateVadFlags": flags, **missing}), EventList=0x1000, has_member=lambda name: name == "EventList")
    outer = SimpleNamespace(Core=node, has_member=lambda name: name == "Core") if core else node
    outer.get_private_memory = lambda: private
    events = {0x1000: SimpleNamespace(WaitReason=2, Next=0x2000), 0x2000: SimpleNamespace(WaitReason=reason, Next=0x1000, BitMap=SimpleNamespace(Buffer=buffer))}
    return SimpleNamespace(object=lambda name, offset, absolute: events[offset]), outer


@pytest.mark.parametrize("watched, expected", [
    ({}, 0x5000), ({"core": True}, 0x5000), ({"watch": 0}, 0), ({"private": 0}, 0),  # in a view this bit is something else
    ({"large": 1}, None), ({"size": 1}, None), ({"reason": 8}, None), ({"buffer": 0}, None),
    ({"PrivateVadFlags": SimpleNamespace()}, None),  # an older version of Windows
])  # fmt: skip
def test_where_the_marks_of_written_pages_are(watched, expected):
    import thaw

    assert thaw.Thaw._watch(*vad(**watched)) == expected


def test_marks_that_the_image_does_not_have():
    import thaw
    from thawcore.source import Region
    from volatility3.framework.exceptions import InvalidAddressException

    def read(address, length):
        raise InvalidAddressException("primary", address, "paged out")

    known = thaw.VolatilitySource.__new__(thaw.VolatilitySource)
    known._layer, known._written = SimpleNamespace(read=read), {}
    assert known.written(Region(0x10000, 0x20000, "PAGE_READWRITE", watch=0x5000)) is None
    assert known.written(Region(0x20000, 0x30000, "PAGE_READWRITE", watch=None)) is None


@pytest.mark.parametrize("only_shared", [0, 0xFFFFFFFF0000 << 16 | 0x490, "direct"], ids=["empty", "vad", "direct"])
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_page_that_only_the_section_has(tmp_path, isf, only_shared):
    """No process has the page with the system call stubs, the shared page table entry does."""
    import make_image

    image, _ = make_image.make(isf, only_shared=only_shared)
    base, branch = run(tmp_path, isf, image, "windows.thaw")
    assert "waiting in NtDelayExecution" in base["Detail"]
    calls = [c["Call"] for c in branch["__children"] if c["Type"] == "syscall"]
    assert calls[:6] == ["NtReadFile", "NtClose", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateFile", "NtWriteFile"]


@pytest.mark.parametrize("owner, found", [
    (lambda entry: entry | 1, True),  # locked at this moment
    (lambda entry: entry + 8, False), (lambda entry: None, False),
], ids=["same", "other", "unknown"])  # fmt: skip
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_page_that_is_used_for_something_else(tmp_path, isf, owner, found):
    """The shared entry of a running computer is older than what the kernel says about the page: this is not the page of the file."""
    import make_image

    image, _ = make_image.make(isf, only_shared=0, owner=owner)
    base = run(tmp_path, isf, image, "windows.thaw", "--tid", "5000")[0]
    assert ("is paged out" in base["__children"][-1]["Call"]) != found


@pytest.mark.parametrize("entry, reading", [(0, True), ("transition", True), ("transition", False)], ids=["shared", "own", "own, complete"])
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_page_that_is_still_being_read(tmp_path, isf, entry, reading):
    """The page table has its place already, but the disk has not sent it yet.  What is there now is no code."""
    import make_image

    image, _ = make_image.make(isf, only_shared=entry, reading=reading)
    base = run(tmp_path, isf, image, "windows.thaw", "--tid", "5000")[0]
    assert ("is paged out" in base["__children"][-1]["Call"]) == reading


@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_changed_page_is_not_replaced(tmp_path, isf):
    """The process had its own version of the page, in the page file: the common copy is not it."""
    import make_image

    image, _ = make_image.make(isf, only_shared=5 << 32 | 0x84)
    base = run(tmp_path, isf, image, "windows.thaw", "--tid", "5000")[0]
    assert "is paged out" in base["__children"][-1]["Call"]


def test_symbols_without_the_thread_pool(tmp_path):
    """Those of Windows 8.1 lack its structures.  The warning must not claim that there are no symbols."""
    import make_image

    image, _ = make_image.make(TABLES[-1], timer=True)
    symbols = fakewin.ntdll_symbols()
    del symbols["user_types"]["_TP_IO"]
    assert [r["TID"] for r in run(tmp_path, TABLES[-1], image, "windows.thaw", ntdll=symbols)] == [5000, 5000]
    done = subprocess.run(["vol", "-q", "--offline", "--cache-path", tmp_path / "cache", "-p", PLUGINS, "-s", tmp_path / "symbols",
                           "-f", tmp_path / "image.raw", "windows.thaw"], capture_output=True, text=True, timeout=300)  # fmt: skip
    assert "the symbols of this ntdll do not describe its thread pool" in done.stderr


# --- symbols of ntdll that cannot be had --------------------------------------------------------------


def test_symbols_that_cannot_be_stored(tmp_path):
    """There is no folder for the symbols of ntdll and none can be made, as on a read-only disk."""
    import make_image

    image, _ = make_image.make(TABLES[-1], timer=True)
    (tmp_path / "symbols" / "windows").mkdir(parents=True)
    (tmp_path / "symbols" / "windows" / "ntdll.pdb").touch()  # a file is in the way, which even root cannot ignore
    assert [r["TID"] for r in run(tmp_path, TABLES[-1], image, "windows.thaw")] == [5000, 5000]


@pytest.fixture
def layout(monkeypatch, caplog):
    """Ask for the thread pool of a process, with a stand-in for the download.  Returns (layout, what was asked for, warnings)."""
    import thaw
    from thawcore import engine, pe

    def ask(download, pdb=b"ntdll.pdb"):
        asked = []

        def load(context, guid, age, name, *_):
            asked.append(name)
            return download()

        monkeypatch.setattr(thaw, "engine", engine, raising=False)  # outside of Volatility they are not found
        monkeypatch.setattr(thaw, "pe", pe, raising=False)
        monkeypatch.setattr(thaw.pdbutil.PDBUtility, "load_windows_symbol_table", load)
        monkeypatch.setattr(thaw.Thaw, "context", None, raising=False)
        monkeypatch.setattr(thaw.Thaw, "config_path", "plugins.Thaw", raising=False)
        image = fakewin.make_ntdll(pdb=(fakewin.NTDLL_GUID, 1, pdb))[0]
        src = SimpleNamespace(wow64=False, modules=[SimpleNamespace(name="ntdll.dll", base=fakewin.NTDLL)],
                              read=lambda address, size: image[address - fakewin.NTDLL :][:size])  # fmt: skip
        self = thaw.Thaw.__new__(thaw.Thaw)
        self._layouts, self._processes, self._progress_callback = {}, [], None
        return self._layout(src), asked, [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]

    return ask


def fails(error):
    def download():
        raise error

    return download


@pytest.mark.parametrize("error", [
    OSError(errno.EROFS, "Read-only file system"), ConnectionResetError(errno.ECONNRESET, "reset"), BadStatusLine("a login page"),
], ids=lambda e: type(e).__name__)  # fmt: skip
def test_download_that_fails(layout, error):
    warning = "Thread pool callbacks are not searched, there are no symbols for ntdll"
    assert layout(fails(error)) == (None, ["ntdll.pdb"], [warning])


def test_mistake_in_a_download_is_not_hidden(layout):
    with pytest.raises(TypeError):
        layout(fails(TypeError("a bug")))


@pytest.mark.parametrize("name", [b"../../away/ntdll.pdb", b"/tmp/ntdll.pdb", b"other.pdb"])
def test_name_of_the_symbols_is_not_trusted(layout, name):
    """Code in the process can change the name, and Volatility makes a folder with it."""
    found, asked, warnings = layout(lambda: "table", name)
    assert found is None and asked == [] and len(warnings) == 1


@pytest.mark.parametrize("name", ["wntdll.pdb", "Ntdll.pdb"])
def test_other_names_of_the_symbols(layout, name):
    """The 32-bit ntdll has a name of its own.  Microsoft does not always write names the same way."""
    assert layout(lambda: None, name.encode())[1] == [name]


def test_symbols_only(monkeypatch):
    """Asks for the symbols of the 64-bit and of the 32-bit ntdll, and does not even look for threads."""
    import thaw

    asked = []
    monkeypatch.setattr(thaw, "MISSING", "")
    monkeypatch.setattr(thaw, "engine", SimpleNamespace(Limits=lambda blocks: None), raising=False)
    monkeypatch.setattr(thaw.symbols, "symbol_table_is_64bit", lambda **_: True)
    monkeypatch.setattr(thaw.pslist.PsList, "list_processes", lambda *_: [SimpleNamespace(UniqueProcessId=n) for n in (4, 8)])
    monkeypatch.setattr(thaw.Thaw, "config", {"kernel": "k", "budget": 1, "symbols-only": True}, raising=False)
    monkeypatch.setattr(thaw.Thaw, "context", SimpleNamespace(modules={"k": SimpleNamespace(symbol_table_name="k")}), raising=False)
    monkeypatch.setattr(thaw.Thaw, "_load", lambda self, process, processes: process.UniqueProcessId)
    monkeypatch.setattr(thaw.Thaw, "_layout", lambda self, src, low: asked.append((src, low)))
    self = thaw.Thaw.__new__(thaw.Thaw)
    self._progress_callback = None
    assert list(self._generator()) == [] and asked == [(4, False), (4, True), (8, False), (8, True)]


def test_reply_from_the_network_without_a_network(tmp_path):
    import make_image

    image, _ = make_image.make(TABLES[-1])
    assert run(tmp_path, TABLES[-1], image, "windows.thaw", "--reply", "http://127.0.0.1/reply.bin") == []
