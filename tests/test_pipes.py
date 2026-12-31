"""Reading from a pipe that the program had open when the image was taken."""
import pytest
from fakewin import CONTEXT
from test_core import trace
from test_names import attributes
from test_sync import OUT, ask, number, process, start  # noqa: F401
from thawcore import kernel
from thawcore.source import Opened, Volume

PIPE = Volume("\\Device\\NamedPipe", 0x11, 0x20000)
STATUS, BUFFER, POSITION = OUT + 0x20, OUT + 0x40, OUT + 0x80
HANDLES = {
    0x40: Opened("file", 0x12019F, name=PIPE.name + "\\a", volume=PIPE), 0x44: Opened("file", 0x120089, volume=PIPE),
    0x48: Opened("file", 1, name="\\Device\\HarddiskVolume3\\a.txt", volume=Volume("\\Device\\HarddiskVolume3", 7, 0x20020, "\\filesystem\\ntfs")),
    0x4C: Opened("file", 1, name="\\Device\\Afd\\Endpoint", volume=Volume("\\Device\\Afd", 0x11, 0)),
    0x50: Opened("file", 1, volume=Volume("\\Device\\Mailslot", 0xC, 0)), 0x54: Opened("file", 1, volume=Volume("\\Device\\ConDrv", 0x50, 0)),
    0x58: Opened("file", 1, volume=Volume("", 0x11, 0x20000)), 0x5C: Opened("file", 1), 0x60: Opened("event", 0x1F0003),
}  # fmt: skip
WRITTEN, CLOSED = "other end writes", "other end is closed"


@pytest.fixture
def pipes(process, monkeypatch):  # noqa: F811
    monkeypatch.setattr(process.source, "opened", HANDLES.get, raising=False)
    run = start(process, attributes(CONTEXT, "\\Device\\NamedPipe\\b"))
    run.write(OUT, b"\xcc" * 0x80)
    return run


def read(run, handle, position=0, choice=None):
    args = [handle, 0, 0, 0, STATUS, BUFFER, 0x24, position, 0, 0, 0, 0]
    asked = kernel.alternatives(kernel.Call("NtReadFile", run, args))
    reply = ask(run, "NtReadFile", *args, choice=choice)
    return (kernel.status_name(reply.status), reply.basis, reply.stop), asked


def test_nothing_arrives_in_a_pipe(pipes):
    """The call is assumed not to come back.  Memory changes only if a branch says that there is data."""
    for handle in (0x40, 0x44, 0x41, 0x43):  # the two lowest bits of a handle do not count
        assert read(pipes, handle) == (("PENDING", "assumed", "thread waits for data to read"), (WRITTEN, CLOSED))
        assert read(pipes, handle, choice=CLOSED)[0] == ("PIPE_BROKEN", "forced", "")
    assert pipes.read(OUT, 0x80) == b"\xcc" * 0x80
    assert read(pipes, 0x40, choice=WRITTEN)[0] == ("SUCCESS", "forced", "")
    assert pipes.read(BUFFER, 0x28) == b"A" * 0x24 + b"\xcc" * 4  # made up, and not more than was asked for
    assert (number(pipes, STATUS), number(pipes, STATUS + 8)) == (0, 0x24)


def test_what_is_read_as_before(pipes, monkeypatch):
    """Other files, those of which too little is known, and calls that may return before there is data."""
    ask(pipes, "NtOpenFile", OUT, 0x100001, CONTEXT, STATUS)
    monkeypatch.setitem(HANDLES, number(pipes), HANDLES[0x40])  # a pipe that the trace opened, whatever the image has there
    for handle, position in [(value, 0) for value in (*list(HANDLES)[2:], 0x99C)] + [(0x40, POSITION)]:
        pipes.write(STATUS, b"\xcc" * 16)
        pipes.write(POSITION, bytes(8))
        assert read(pipes, handle, position) == (("END_OF_FILE", "assumed", ""), ()), hex(handle)
        assert (number(pipes, STATUS), number(pipes, STATUS + 8)) == (0xC0000011, 0)
    monkeypatch.setattr(pipes.source, "opened", lambda handle: None)
    assert read(pipes, 0x40) == (("END_OF_FILE", "assumed", ""), ())


def test_a_program_that_reads_until_there_is_something():
    """That is what a browser does.  It reads again after END_OF_FILE, and leaves only if the pipe is broken."""
    code = """
    push rbx
    sub rsp, 0x50
    again:
    mov r10, 0x40
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    lea rax, [rsp+0x40]
    mov [rsp+0x28], rax
    mov [rsp+0x30], rax
    mov qword [rsp+0x38], 0x24
    mov qword [rsp+0x40], 0
    mov eax, {NtReadFile}
    syscall
    cmp eax, 0xC000014B
    jne again
    mov r10, 0x40
    mov eax, {NtClose}
    syscall
    add rsp, 0x50
    pop rbx
    ret
    """
    base, written, closed = trace(code, prepare=lambda source: setattr(source, "opened", HANDLES.get), branches=12)
    assert [event.name for event in base.events if event.kind == "syscall"] == ["NtReadFile"] and base.stop == "thread waits for data to read"
    assert written.question.choice == WRITTEN and written.stop == base.stop  # it reads again, and nothing more arrives
    assert [event.name for event in written.events if event.kind == "syscall"] == ["NtReadFile"] * 2
    assert [[event.name for event in branch.new] for branch in (written, closed)] == [["NtReadFile"], ["NtReadFile", "NtClose"]]
    assert closed.question.choice == CLOSED and closed.stop == "thread function returned"
    assert [event.name for event in closed.events if event.kind == "syscall"] == ["NtReadFile", "NtClose"]
