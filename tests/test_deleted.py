"""Programs that run from a file that was deleted before anyone could look at it (process ghosting)."""
import shutil
from types import SimpleNamespace

import fakewin
import pytest
from fakewin import INJECTED, KERNEL32
from test_plugin import TABLES, run
from test_running import cpu, found, plugin  # noqa: F401
from thawcore.source import Module, Region

FILE = "\\Users\\lab\\AppData\\Local\\Temp\\TH139B.tmp"
REMARK = "code from a deleted file (th139b.tmp)"


def ghost(deleted=True) -> fakewin.FakeProcess:
    process = fakewin.FakeProcess(b"\xc3" * 64)
    region = process.region_at(INJECTED)
    region.private, region.path, region.deleted = False, FILE, deleted
    return process


# --- reading the image ----------------------------------------------------------------------------


def view(private=0, kind=5, pending=1):
    """What the plugin reads of a mapped file."""
    file = SimpleNamespace(Type=kind, DeletePending=pending)
    pointer = SimpleNamespace(dereference=lambda: SimpleNamespace(cast=lambda name: file))
    return SimpleNamespace(get_private_memory=lambda: private, Subsection=SimpleNamespace(ControlArea=SimpleNamespace(FilePointer=pointer)))


def test_which_files_are_deleted():
    import thaw
    from volatility3.framework.exceptions import InvalidAddressException

    def gone():
        raise InvalidAddressException("primary", 0x1000, "paged out")

    assert thaw.Thaw._deleted(view()) is True
    lost = view()
    lost.Subsection.ControlArea.FilePointer.dereference = gone
    older = view()
    del older.Subsection.ControlArea.FilePointer  # not in the symbols of this Windows
    for other in (view(pending=0), view(private=1), view(kind=3), view(pending=0x41), lost, older, SimpleNamespace(get_private_memory=lambda: 0)):
        assert thaw.Thaw._deleted(other) is False


def test_image_of_a_deleted_file_is_no_module(monkeypatch):
    import thaw
    from thawcore import source

    monkeypatch.setattr(thaw, "source", source, raising=False)  # outside of Volatility it is not found
    regions = [Region(0x10000, 0x20000, "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\A.dll"),
               Region(0x20000, 0x30000, "PAGE_EXECUTE_WRITECOPY", False, FILE, deleted=True)]  # fmt: skip
    assert thaw.Thaw._modules(regions) == [Module(0x10000, 0x10000, "a.dll")]


def test_its_code_is_hidden_code_with_a_name():
    process = ghost()
    assert not process.is_image_backed(INJECTED) and process.describe(INJECTED + 9) == "th139b.tmp+0x9"
    process.region_at(INJECTED).path = ""  # the page with the name has left the memory
    assert not process.is_image_backed(INJECTED) and process.describe(INJECTED + 9) == "unnamed file+0x9"
    process = ghost(deleted=False)
    assert process.is_image_backed(INJECTED) and process.describe(INJECTED + 9) == hex(INJECTED + 9)


# --- choosing threads --------------------------------------------------------------------------------


def test_remark_replaces_the_excuse_of_a_compiler(plugin):  # noqa: F811
    note = cpu(rip=INJECTED + 9)
    compiler = Module(0x7FFA_4000_0000, 0x1000, "clr.dll")
    hidden, injected = ghost(), fakewin.FakeProcess(b"\xc3" * 64)
    for process in (hidden, injected):
        process.modules.append(compiler)
    ((_, _, first),) = found(plugin, hidden, note)
    assert first.target == "th139b.tmp+0x9"
    assert first.detail == f"called from {INJECTED + 9:#x}, running on CPU 0, all registers from its VBCPU note, {REMARK}"
    ((_, _, first),) = found(plugin, injected, note)
    assert first.detail.endswith("VBCPU note, clr.dll creates code at run time")
    assert found(plugin, ghost(deleted=False), note) == []


def test_start_in_a_deleted_file(plugin):  # noqa: F811
    """The thread waits in a library, and nothing on its stack leads back."""
    library = cpu(rip=KERNEL32 + 0x1000)
    ((_, _, first),) = found(plugin, ghost(), library, begin=INJECTED)
    assert first.detail == f"running on CPU 0, all registers from its VBCPU note, {REMARK}"
    ((_, _, first),) = found(plugin, ghost(), library, begin=INJECTED, fresh=True)
    assert (first.target, first.detail) == ("th139b.tmp+0x0", f"start address, unknown argument, {REMARK}")
    assert found(plugin, ghost(deleted=False), library, begin=INJECTED) == []
    ((_, _, first),) = found(plugin, ghost(), library, tid=5000)
    assert REMARK not in first.detail


def test_callback_in_a_deleted_file():
    import thaw

    self = thaw.Thaw.__new__(thaw.Thaw)
    assert self._why_suspicious(ghost(), INJECTED) == f", {REMARK}"
    assert self._why_suspicious(fakewin.FakeProcess(b"\xc3"), INJECTED) == ""


# --- with Volatility ------------------------------------------------------------------------------------


@pytest.mark.skipif(not TABLES or not shutil.which("vol"), reason="THAW_ISF or vol missing")
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_program_from_a_deleted_file(tmp_path, isf):
    """It is found, and followed like injected code.  The same program from a file that is there is not."""
    import make_image

    image, _ = make_image.make(isf, "PAGE_EXECUTE_WRITECOPY", file=FILE, deleted=True)
    base, branch = run(tmp_path, isf, image, "windows.thaw")
    assert base["TID"] == 5000 and base["Detail"].startswith("waiting in NtDelayExecution, called from 0x")
    assert base["Detail"].endswith(f"all registers recovered, {REMARK}")
    calls = [c["Call"] for c in branch["__children"] if c["Type"] == "syscall"]
    assert calls[:6] == ["NtReadFile", "NtClose", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateFile", "NtWriteFile"]
    assert all(c["Origin"] == "direct" for c in branch["__children"][:6])
    image, _ = make_image.make(isf, "PAGE_EXECUTE_WRITECOPY", file=FILE)
    assert run(tmp_path, isf, image, "windows.thaw") == []


@pytest.mark.skipif(not TABLES or not shutil.which("vol"), reason="THAW_ISF or vol missing")
@pytest.mark.parametrize("suspended, quality", [("waiting", "all registers recovered"), ("new", "rbx, rsi, rdi, r12-r15 unknown")])
def test_suspended_thread_of_a_deleted_file(tmp_path, suspended, quality):
    """The detail column says both, and the trace goes on."""
    import make_image

    image, _ = make_image.make(TABLES[-1], "PAGE_EXECUTE_WRITECOPY", file=FILE, deleted=True, suspended=suspended)
    base, branch = run(tmp_path, TABLES[-1], image, "windows.thaw")
    assert base["TID"] == 5000 and base["Detail"].endswith(f"{quality}, suspended, {REMARK}")
    assert [c["Origin"] for c in branch["__children"] if c["Call"] == "NtReadFile"] == ["direct"]
