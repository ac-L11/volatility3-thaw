"""Names of handles and objects that the image has, and what they change: where a file is, whether it can be written, and
which objects exist."""
import struct
from types import SimpleNamespace

import make_image
import pytest
import thaw
from fakewin import CONTEXT
from test_plugin import run
from test_sync import OUT, ask, number, process, start  # noqa: F401
from test_threads import every_table, images
from thawcore import kernel, source
from thawcore.nt.base import Handle
from thawcore.source import Opened
from volatility3.framework.exceptions import InvalidAddressException

DENIED, MISSING = 0xC0000022, 0xC0000034
READ, WRITE = 0x80100080, 0xC0100080  # GENERIC_READ, and GENERIC_WRITE too
SUPERSEDE, OPEN, CREATE, OPEN_IF, OVERWRITE, OVERWRITE_IF = range(6)
WRITABLE = "disc is writable"
DISC, FOLDER, DISK, PLAIN = 0x40, 0x44, 0x48, 0x4C  # handles from the image
OPENED = {
    DISC: Opened("file", 0x100020, name="\\Device\\CdRom1\\", disc="\\Device\\CdRom1"),
    FOLDER: Opened("file", 0x100020, name="\\Device\\CdRom1\\Tools", disc="\\Device\\CdRom1"),
    DISK: Opened("file", 0x100020, name="\\Device\\HarddiskVolume2\\Users"), PLAIN: Opened("file", 0x100020),
}  # fmt: skip


def attributes(at, name, root=0, flags=0x40):
    """OBJECT_ATTRIBUTES at ``at``, followed by the name."""
    text = name.encode("utf-16-le")
    return struct.pack("<6QHHIQ", 48, root, at + 48, flags, 0, 0, len(text), len(text), 0, at + 64) + text


def named(process, name="log.txt", root=0, opened=OPENED):  # noqa: F811
    run = start(process, attributes(CONTEXT, name, root))
    run.source.opened = opened.get
    return run


def place(run, disposition, access=WRITE, choice=None):
    """The answer of NtCreateFile as (status, basis, name), and what is asked about it.  None: the same with NtOpenFile."""
    name, args = "NtOpenFile", [OUT, access, CONTEXT, OUT + 16, 0, 0]
    if disposition is not None:
        name, args = "NtCreateFile", [OUT, access, CONTEXT, OUT + 16, 0, 0, 0, disposition, 0, 0, 0]
    asked = kernel.alternatives(kernel.Call(name, run, args + [0]))
    reply = ask(run, name, *args, choice=choice)
    return (reply.status, reply.basis, reply.target), asked


# --- folders that were open already -----------------------------------------------------------------------


@pytest.mark.parametrize("access, disposition, status, basis, asked", (
    (WRITE, OPEN, MISSING, "assumed", "writable file exists"), (READ, OPEN, MISSING, "assumed", "file exists"),
    (WRITE, None, MISSING, "assumed", "writable file exists"), (READ, None, MISSING, "assumed", "file exists"),
    (READ, OVERWRITE, MISSING, "assumed", "writable file exists"), (READ, OPEN_IF, DENIED, "assumed", "file exists"),
    (WRITE, OPEN_IF, DENIED, "image", WRITABLE), (READ, SUPERSEDE, DENIED, "image", WRITABLE),
    (READ, CREATE, DENIED, "image", WRITABLE), (WRITE, OVERWRITE_IF, DENIED, "image", WRITABLE),
))  # fmt: skip
def test_a_disc_that_can_only_be_read(process, access, disposition, status, basis, asked):  # noqa: F811
    for root, name in ((DISC, "\\Device\\CdRom1\\log.txt"), (FOLDER + 3, "\\Device\\CdRom1\\Tools\\log.txt")):
        run = named(process, root=root)
        assert place(run, disposition, access) == ((status, basis, name), (asked,))
        assert (number(run, OUT + 16), run.world.handles, run.world.files) == (status, {}, {})
        assert place(run, disposition, access, choice=asked)[0] == (0, "forced", name)
        made = b"A" * 64 if asked.endswith("exists") else b""
        assert run.world.files == {name.lower(): made}


@pytest.mark.parametrize("right", [0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x10000000, 0x40000000])
def test_every_right_that_would_change_a_disc(process, right):  # noqa: F811
    assert place(named(process, root=DISC), OPEN_IF, right) == ((DENIED, "image", "\\Device\\CdRom1\\log.txt"), (WRITABLE,))
    assert place(named(process, root=DISC), OPEN_IF, 0x821200A9)[1] == ("file exists",)  # all others


def test_a_file_that_a_question_put_on_the_disc(process):  # noqa: F811
    run, name = named(process, root=DISC), "\\Device\\CdRom1\\log.txt"
    place(run, OPEN, READ, choice="file exists")
    assert place(run, OPEN, READ) == place(run, OPEN_IF, READ) == ((0, "assumed", name), ())
    for disposition, access in ((OPEN, WRITE), (OPEN_IF, WRITE), (OVERWRITE, READ), (OVERWRITE_IF, READ)):
        assert place(run, disposition, access) == ((DENIED, "image", name), (WRITABLE,))
    assert place(run, OPEN, WRITE, choice=WRITABLE)[0] == (0, "forced", name) and run.world.files == {name.lower(): b"A" * 64}
    run.write(CONTEXT, attributes(CONTEXT, "other.txt", FOLDER))  # and so is the whole disc from now on
    assert place(run, CREATE) == ((0, "assumed", "\\Device\\CdRom1\\Tools\\other.txt"), ())


def test_a_folder_that_the_trace_opened_there(process):  # noqa: F811
    run = named(process, "sub", DISC)
    place(run, OPEN, READ, choice="file exists")
    for name in ("deeper", "log.txt"):
        run.write(CONTEXT, attributes(CONTEXT, name, number(run)))
        reply = place(run, OPEN, READ, choice="file exists" if name == "deeper" else None)
    assert reply == ((MISSING, "assumed", "\\Device\\CdRom1\\sub\\deeper\\log.txt"), ("file exists",))
    assert place(run, CREATE)[0][:2] == (DENIED, "image")


def test_other_folders_only_get_their_name(process):  # noqa: F811
    for root, name in ((DISK, "\\Device\\HarddiskVolume2\\Users\\log.txt"), (PLAIN, "<handle 0x4c>\\log.txt"), (0x50, "<handle 0x50>\\log.txt")):
        assert place(named(process, root=root), OPEN) == ((MISSING, "assumed", name), ("file exists",))
        run = named(process, root=root)
        assert place(run, CREATE) == ((0, "assumed", name), ()) and run.world.files == {name.lower(): b""}
        assert (ask(run, "NtQueryAttributesFile", CONTEXT, OUT).target, ask(run, "NtDeleteFile", CONTEXT).status) == (name, 0)
        assert ask(run, "NtQueryAttributesFile", CONTEXT, OUT).status == MISSING
    assert place(named(process, "\\Device\\CdRom1\\log.txt"), OPEN) == ((0, "assumed", "\\Device\\CdRom1\\log.txt"), ())  # as before
    keys = named(process, "Software", 0x40, {0x40: Opened("key", 0xF003F, name="\\REGISTRY\\MACHINE")})
    assert ask(keys, "NtOpenKey", OUT, 0x20019, CONTEXT).target == "<handle 0x40>\\Software"


# --- the name of an object --------------------------------------------------------------------------------

MACHINE = "\\REGISTRY\\MACHINE"
SELF, THREAD = (1 << 64) - 1, (1 << 64) - 2
NAMES = {
    0x40: Opened("key", 0xF003F, name=MACHINE), 0x44: Opened("directory", 0xF, name="\\Sessions\\1\\BaseNamedObjects"),
    0x48: Opened("event", 0x1F0003, name=""), 0x4C: Opened("file", 1, name="\\Device\\CNG"), 0x50: Opened("event", 0x1F0003),
    0x54: Opened("process", 0x1000, pid=1000, name=""),
}  # fmt: skip


def about(run, handle, length=0x210, buffer=OUT + 0x100, p_length=OUT + 0x80, kind=1):
    """The answer of NtQueryObject as (status, basis, size that it tells), and what is in the buffer."""
    run.write(OUT, b"\xcc" * 0x800)
    reply = ask(run, "NtQueryObject", handle, kind, buffer, length, p_length)
    return (reply.status, reply.basis, number(run, OUT + 0x80, 4) & 0xFFFFFFFF), run.read(OUT + 0x100, 0x700)


def written(name, room=2, buffer=OUT + 0x100):
    """What Windows puts there."""
    text = name.encode("utf-16-le")
    return struct.pack("<HHIQ", len(text), len(text) + room, 0, buffer + 16) + text + b"\0\0" if name else bytes(16)


@pytest.mark.parametrize("handle, name, room", (
    (0x40, MACHINE, 0), (0x43, MACHINE, 0), (0x44, "\\Sessions\\1\\BaseNamedObjects", 2), (0x48, "", 0), (0x4C, "\\Device\\CNG", 2),
    (0x54, "", 0), (SELF, "", 0), (THREAD, "", 0),
))  # fmt: skip
def test_names_of_what_the_image_has_open(process, handle, name, room):  # noqa: F811
    run, data = named(process, opened=NAMES), written(name, room)
    for length in (0x210, len(data)):
        reply, found = about(run, handle, length)
        assert reply == (0, "image", len(data)) and found == data.ljust(0x700, b"\xcc")
    assert about(run, handle, p_length=0)[0] == (0, "image", 0xCCCCCCCC)
    for length in {len(data) - 1, min(16, len(data) - 1), 15, 0}:  # Windows also puts some of it there
        status = 0x80000005 if handle == 0x4C and length >= 16 else 0xC0000004
        assert about(run, handle, length, OUT + 0x100 if length else 0) == ((status, "image", len(data)), b"\xcc" * 0x700)


def test_names_that_the_answer_cannot_tell(process):  # noqa: F811
    run, nothing = named(process, opened=NAMES), 0xCCCCCCCC
    assert [about(run, handle)[0] for handle in (0x50, 0x58)] == [(0xC0000002, "unmodelled", nothing)] * 2
    assert [about(run, handle)[0] for handle in (0, 3, 0x400, 1 << 40)] == [(0xC0000008, "image", nothing)] * 4
    assert [about(run, 0x40, kind=kind)[0] for kind in (0, 2, 3, 4)] == [(0xC0000002, "unmodelled", nothing)] * 4
    assert about(run, 0, buffer=OUT + 0x102, p_length=0x123)[0] == (0x80000002, "image", nothing)
    assert [about(run, 0, *bad)[0][0] for bad in ((16, 0x1230), (0, 0x1230, 0x123), (0x4000,), (16, OUT, CONTEXT + 0xFFE))] == [0xC0000005] * 4


def opens(run, call, name, root, *more):
    run.write(CONTEXT, attributes(CONTEXT, name, root))
    assert ask(run, call, OUT, 0x1F0003, CONTEXT, *more, choice="exists").status < 1 << 31
    return number(run)


def test_names_of_what_the_trace_opened(process):  # noqa: F811
    run = named(process, opened=NAMES)
    key = opens(run, "NtOpenKey", "Software", 0x40)
    deeper = opens(run, "NtOpenKeyEx", "Classes\\.txt", key)
    ask(run, "NtDuplicateObject", SELF, deeper, SELF, OUT, 0, 0, 2)
    same = number(run)
    mutant, file = opens(run, "NtCreateMutant", "one", 0x44), opens(run, "NtOpenFile", "\\Device\\CNG", 0, OUT + 16)
    full = opens(run, "NtOpenKey", "\\Registry\\User", 0)
    ask(run, "NtCreateEvent", OUT, 0x1F0003, 0, 0, 0)
    event = number(run)
    for handle, name, room in (
        (key, MACHINE + "\\Software", 0), (deeper, MACHINE + "\\Software\\Classes\\.txt", 0), (same, MACHINE + "\\Software\\Classes\\.txt", 0),
        (mutant, "\\Sessions\\1\\BaseNamedObjects\\one", 2), (file, "\\Device\\CNG", 2), (full, "\\Registry\\User", 0), (event, "", 0),
    ):  # fmt: skip
        reply, found = about(run, handle)
        assert reply == (0, "assumed", len(written(name, room))) and found.startswith(written(name, room))
    assert run.world.handles[key].name == "<handle 0x40>\\Software"  # what other calls show is as before
    ask(run, "NtClose", key)
    assert about(run, key)[0][:2] == (0xC0000008, "image")


def test_names_that_only_the_trace_uses(process):  # noqa: F811
    run = named(process, opened=NAMES)
    handles = [opens(run, "NtOpenFile", "\\??\\C:\\a.txt", 0, OUT + 16), opens(run, "NtOpenKey", "Software", 0x50)]
    ask(run, "NtCreateSection", OUT, 0xF001F, 0, 0, 2, 0x1000000, handles[0])  # shown with the name of its file
    handles.append(number(run))
    ask(run, "NtCreateTimer", OUT, 0x1F0003, 0, 0)
    handles.append(number(run))
    assert [about(run, handle)[0][:2] for handle in handles] == [(0xC0000002, "unmodelled")] * 4
    ask(run, "NtOpenProcessToken", SELF, 8, OUT)
    token = number(run)
    ask(run, "NtCreateSection", OUT, 0xF001F, 0, 0, 2, 0x8000000, 0)
    assert [about(run, handle)[0] for handle in (token, number(run))] == [(0, "assumed", 16)] * 2
    run.world.handles[token] = Handle("key", "\\" + "x" * 0x7FFE)
    assert about(run, token)[0][:2] == (0xC0000002, "unmodelled")


# --- what else kernelbase asks about a key before it opens another -----------------------------------------

TAGGED = {
    0x40: Opened("key", 0xF003F, name=MACHINE, tags=0x100), 0x44: Opened("key", 1, name="", tags=0), 0x48: Opened("key", 0x20019, name=None),
    0x4C: Opened("key", 0, name=MACHINE, tags=1), 0x50: Opened("event", 0x1F0003, name=""), 0x54: Opened("process", 0x1000, pid=1000, name=""),
}  # fmt: skip


def key_about(run, handle, kind=7, length=0x100, buffer=OUT + 0x100, p_length=OUT + 0x80):
    """The answer of NtQueryKey as (status, basis, size that it tells), and what is in the buffer."""
    run.write(OUT, b"\xcc" * 0x800)
    reply = ask(run, "NtQueryKey", handle, kind, buffer, length, p_length)
    return (reply.status, reply.basis, number(run, OUT + 0x80, 4) & 0xFFFFFFFF), run.read(OUT + 0x100, 0x700).rstrip(b"\xcc")


def set_tags(run, handle, tags, kind=5, length=4, buffer=OUT + 0x40):
    run.write(OUT + 0x40, struct.pack("<Q", tags))
    reply = ask(run, "NtSetInformationKey", handle, kind, buffer, length)
    return reply.status, reply.basis


def test_what_windows_tells_about_a_key(process):  # noqa: F811
    run, text = named(process, opened=TAGGED), MACHINE.encode("utf-16-le")
    name, nothing = struct.pack("<I", len(text)) + text, 0xCCCCCCCC
    for handle in (0x40, 0x43):
        assert key_about(run, handle) == key_about(run, handle, length=4) == ((0, "image", 4), struct.pack("<I", 0x100))
        assert key_about(run, handle, 3) == key_about(run, handle, 3, len(name)) == ((0, "image", len(name)), name)
    for length in (4, 5, len(name) - 1):  # the length is that of the whole name
        assert key_about(run, 0x40, 3, length) == ((0x80000005, "image", len(name)), name[:length])
    for kind, size in ((3, len(name)), (7, 4)):
        assert [key_about(run, 0x40, kind, length)[0] for length in (0, 3)] == [(0xC0000023, "image", size)] * 2
    unknown = (0xC0000002, "unmodelled", nothing), b""
    assert [key_about(run, handle, kind) for handle, kind in ((0x44, 3), (0x48, 3), (0x48, 7), (0x58, 3), (0x58, 7))] == [unknown] * 5
    assert [key_about(run, 0x40, kind) for kind in (0, 1, 2, 4, 5, 6, 8)] == [unknown] * 7


def test_handles_that_are_not_to_a_key(process):  # noqa: F811
    run = named(process, opened=TAGGED)
    for kind in (3, 7):
        assert [key_about(run, handle, kind)[0][0] for handle in (SELF, THREAD, 0x50, 0x54)] == [0xC0000024] * 4
        assert [key_about(run, handle, kind)[0][0] for handle in (0, 0x400, 1 << 40, 0x4C)] == [0xC0000008] * 3 + [DENIED]
    assert [set_tags(run, handle, 1)[0] for handle in (SELF, 0x50, 0x54, 0, 0x4C)] == [0xC0000024] * 3 + [0xC0000008, 0]
    assert key_about(run, 0, 9, buffer=1, p_length=0)[0][0] == 0xC000000D
    assert key_about(run, 0, buffer=OUT + 0x102, p_length=0)[0][0] == 0x80000002
    assert [key_about(run, 0, 7, *bad)[0][0] for bad in ((4, 0x1230), (4, OUT, 0), (0, 1, 0x123))] == [0xC0000005] * 3
    assert [set_tags(run, 0, 1, kind, length, 1)[0] for kind, length in ((6, 4), (5, 8), (0, 4), (5, 4))] == [0xC0000003, 0xC0000004, 0xC0000004, 0xC0000005]
    assert [set_tags(run, 0x40, 1, kind, 4 if kind else 8) for kind in range(5)] == [(0xC0000002, "unmodelled")] * 5


def test_tags_go_with_the_handle(process):  # noqa: F811
    tags = lambda handle: (lambda reply: (reply[0][1], reply[1]))(key_about(run, handle))  # noqa: E731
    is_ = lambda value, basis="assumed": (basis, struct.pack("<I", value))  # noqa: E731
    run = named(process, opened=TAGGED)
    child = opens(run, "NtOpenKeyEx", "Software", 0x40)
    assert tags(child) == is_(0x100)  # that of the key that the name begins at
    assert set_tags(run, child, 0x12340400) == (0, "assumed")
    made = opens(run, "NtCreateKey", "deeper", child, 0, 0, 0, 0)
    ask(run, "NtDuplicateObject", SELF, child, SELF, OUT, 0, 0, 2)
    same = number(run)
    assert [tags(handle) for handle in (child, made, same, 0x40)] == [is_(0x400)] * 3 + [is_(0x100, "image")]
    assert set_tags(run, 0x40, 1) == (0, "assumed") and tags(0x40) == is_(1) and tags(child) == is_(0x400)
    assert run.source.opened(0x40).tags == 0x100  # other traces start with that of the image
    assert tags(opens(run, "NtOpenKey", MACHINE + "\\Software", 0)) == is_(0)
    assert tags(opens(run, "NtOpenKey", "Software", 0x48)) == ("unmodelled", b"")
    reply, name = key_about(run, made, 3)
    assert reply[:2] == (0, "assumed") and name[4:].decode("utf-16-le") == MACHINE + "\\Software\\deeper"
    ask(run, "NtClose", made)
    assert (key_about(run, made)[0][0], set_tags(run, made, 1)[0]) == (0xC0000008, 0xC0000008)


@images
@every_table
def test_keys_of_a_real_kernel(tmp_path, isf):
    opened = {0x40: ("Key", 0xF003F, MACHINE + "\\SOFTWARE"), 0x48: ("Key", 1, "\\REGISTRY\\USER\\small"), 0x50: ("Mutant", 1, None)}
    calls = [("NtQueryKey", handle, kind, OUT, 0x200, OUT + 0x300) for handle in opened for kind in (3, 7)]
    base = run(tmp_path, isf, make_image.make_calls(isf, bytes(0x1000), calls, opened), "windows.thaw", "--all-events")[0]
    rows = [(row["Result"], row["Basis"], row["Detail"].partition(": ")[2]) for row in base["__children"] if row["Call"] == "NtQueryKey"]
    assert rows == [
        ("SUCCESS", "image", MACHINE + "\\SOFTWARE"), ("SUCCESS", "image", "0x400"), ("NOT_IMPLEMENTED", "unmodelled", ""),
        ("SUCCESS", "image", "0x400"), *[("OBJECT_TYPE_MISMATCH", "image", "")] * 2,
    ]  # fmt: skip


# --- objects that exist already ---------------------------------------------------------------------------

SPACE, EXISTS, COLLISION, OTHER = "\\Sessions\\1\\BaseNamedObjects", 0x40000000, 0xC0000035, 0xC0000024
THERE = {
    SPACE + "\\one": Opened("mutant", 0x1F0001, name=SPACE + "\\one"), SPACE + "\\weak": Opened("mutant", 0x100000, name=SPACE + "\\weak"),
    SPACE + "\\theirs": Opened("mutant", 0, name=SPACE + "\\theirs"), SPACE + "\\two": Opened("section", 0xF0007, name=SPACE + "\\two", size=0x3000),
    SPACE + "\\tick": Opened("event", 0x1F0003, name=SPACE + "\\tick"), SPACE + "\\count": Opened("semaphore", 0, name=SPACE + "\\count", count=(5, 9)),
}  # fmt: skip


def exists(process, call, name, root=0x44, flags=0xC0, access=0x1F0001, choice=None, run=None):  # noqa: F811
    """The run and the answer of a call that names an object as (status, basis), and what is asked about it."""
    if not run:
        run = named(process, opened=NAMES)
        run.source.named = lambda path, exact: THERE.get(path if exact else path.lower().replace(SPACE.lower(), SPACE))
    run.write(CONTEXT, attributes(CONTEXT, name, root, flags))
    run.write(CONTEXT + 0x300, struct.pack("<Q", 0x5000))
    more = {"NtCreateSection": (CONTEXT + 0x300, 4, 0x8000000), "NtCreateSemaphore": (1, 1)}.get(call, ())
    args = [OUT, access, CONTEXT, *more]
    asked = kernel.alternatives(kernel.Call(call, run, args + [0] * 6))
    reply = ask(run, call, *args, choice=choice)
    return run, (reply.status, reply.basis), asked


@pytest.mark.parametrize("call, name, access, status, basis", (
    ("NtCreateMutant", "one", 0x1F0001, EXISTS, "image"), ("NtCreateMutant", "ONE", 0x1F0001, EXISTS, "image"),
    ("NtOpenMutant", "one", 0x100000, 0, "image"), ("NtOpenMutant", "one", 0x2000000, 0, "image"),
    ("NtCreateMutant", "weak", 0x1F0001, EXISTS, "assumed"), ("NtOpenMutant", "weak", 0x100000, 0, "image"),
    ("NtCreateMutant", "theirs", 0x1F0001, EXISTS, "assumed"), ("NtOpenMutant", "theirs", 0x100000, 0, "assumed"),
    ("NtCreateSection", "two", 0xF0007, EXISTS, "image"), ("NtOpenSection", "two", 4, 0, "image"), ("NtOpenSection", "two", 8, 0, "assumed"),
    ("NtCreateEvent", "tick", 0x1F0003, EXISTS, "image"), ("NtOpenEvent", "tick", 0x1F0003, 0, "image"),
    ("NtCreateSemaphore", "count", 0x1F0003, EXISTS, "assumed"), ("NtOpenSemaphore", "count", 0x1F0003, 0, "assumed"),
))  # fmt: skip
def test_objects_that_the_image_has(process, call, name, access, status, basis):  # noqa: F811
    kind = THERE[SPACE + "\\" + name.lower()].kind
    for root, full in ((0x44, name), (0, SPACE + "\\" + name)):
        run, answer, asked = exists(process, call, full, root, access=access)
        assert (answer, asked) == ((status, basis), (f"{kind} does not exist",))
        assert run.world.handles[number(run)].kind == kind and not run.world.objects
        # The other way round it is what was always answered
        run, answer, _ = exists(process, call, full, root, access=access, choice=asked[0])
        assert answer == ((0, "forced") if "Create" in call else (MISSING, "forced")) and len(run.world.handles) == ("Create" in call)
        _, answer, asked = exists(process, f"NtOpen{call.removeprefix('NtCreate').removeprefix('NtOpen')}", full, root, run=run)
        assert answer == ((0, "assumed") if "Create" in call else (MISSING, "assumed"))
        assert asked == (() if "Create" in call or kind == "section" else (f"{kind} exists",))


def test_the_count_of_a_semaphore(process):  # noqa: F811
    """Some programs keep half of an address in it: they take one, give it back and look at how many there were."""
    run, _, _ = exists(process, "NtOpenSemaphore", "count", access=2 | 0x100000)
    first = number(run)
    assert (ask(run, "NtWaitForSingleObject", first, 0, CONTEXT + 0x308).status, ask(run, "NtReleaseSemaphore", first, 1, OUT + 8).basis) == (0, "assumed")
    assert number(run, OUT + 8, 4) == 4
    assert ask(run, "NtReleaseSemaphore", first, 5, 0).status == 0xC0000047  # nine are the most
    run, _, _ = exists(process, "NtOpenSemaphore", "count", access=2, run=run)
    ask(run, "NtReleaseSemaphore", first, 1, 0), ask(run, "NtReleaseSemaphore", number(run), 1, OUT + 8)
    assert number(run, OUT + 8, 4) == 6  # both handles are to one object
    run, _, _ = exists(process, "NtCreateSemaphore", "count", access=2, choice="semaphore does not exist")
    assert ask(run, "NtReleaseSemaphore", number(run), 1, 0).status == 0xC0000047  # a new one, with one of one


def test_names_that_are_taken(process):  # noqa: F811
    for call, name in (("NtCreateMutant", "one"), ("NtCreateMutant", "theirs"), ("NtCreateSection", "two")):
        run, answer, asked = exists(process, call, name, flags=0x40)  # without OBJ_OPENIF
        assert (answer, asked, run.world.handles) == ((COLLISION, "image"), (f"{THERE[SPACE + chr(92) + name].kind} does not exist",), {})
    for call in ("NtCreateEvent", "NtOpenEvent", "NtCreateSection", "NtOpenSection"):  # of another kind, which counts first
        for flags in (0x40, 0xC0):
            run, answer, asked = exists(process, call, "one", flags=flags)
            assert (answer, asked, run.world.handles) == ((OTHER, "image"), ("mutant does not exist",), {})


def test_names_that_are_not_known_to_be_taken(process):  # noqa: F811
    for name, root, flags in (("new", 0x44, 0xC0), ("one", 0x50, 0xC0), ("one", 0x58, 0xC0), ("one", 0, 0xC0), ("ONE", 0x44, 0x80)):
        assert exists(process, "NtCreateMutant", name, root, flags)[1:] == ((0, "assumed"), ("mutant already exists",))
        assert exists(process, "NtOpenMutant", name, root, flags)[1:] == ((MISSING, "assumed"), ("mutant exists",))
        assert exists(process, "NtCreateSection", name, root, flags)[1:] == ((0, "assumed"), ())
    assert ask(named(process, opened=NAMES), "NtCreateMutant", OUT, 0x1F0001, 0).basis == "assumed"


def test_a_section_that_the_image_has(process):  # noqa: F811
    """What is in it is not read, but a view of it has the right size."""
    run, _, _ = exists(process, "NtOpenSection", "two", access=4)
    handle, _ = number(run), run.write(OUT, bytes(32))
    assert ask(run, "NtMapViewOfSection", handle, SELF, OUT, 0, 0, 0, OUT + 16, 1, 0, 2).basis == "assumed"
    assert (number(run, OUT + 16), run.read(number(run), 0x3000)) == (0x3000, bytes(0x3000))


# --- what is read from the image --------------------------------------------------------------------------

FILES = {
    0x40: ("File", 0x100020, ("\\Device\\CdRom1", "\\", "\\FileSystem\\cdfs")),
    0x44: ("File", 0x100020, ("\\Device\\HarddiskVolume2", "\\Users\\", "\\FileSystem\\Ntfs")),
    0x48: ("File", 0x100020, ("\\Device\\HarddiskVolume2", "Users", "\\FileSystem\\Ntfs")),  # began at another folder
    0x4C: ("File", 0x100020, ("\\Device\\KsecDD", "", "")), 0x50: ("Event", 0x1F0003, None),
}  # fmt: skip


@images
@every_table
def test_files_of_a_real_kernel(tmp_path, isf):
    page = b"".join(attributes(CONTEXT + 0x100 * i, "log.txt", 0x40 + 4 * i).ljust(0x100, b"\0") for i in range(5))
    calls = [("NtCreateFile", OUT, WRITE, CONTEXT + 0x100 * i, OUT + 16, 0, 0, 0, OVERWRITE_IF, 0, 0, 0) for i in range(5)]
    base, disc = run(tmp_path, isf, make_image.make_calls(isf, page, calls, FILES), "windows.thaw")
    rows = [(row["Target"], row["Result"], row["Basis"]) for row in base["__children"] if row["Call"] == "NtCreateFile"]
    assert rows == [
        ("\\Device\\CdRom1\\log.txt", "ACCESS_DENIED", "image"), ("\\Device\\HarddiskVolume2\\Users\\log.txt", "SUCCESS", "assumed"),
        ("<handle 0x48>\\log.txt", "SUCCESS", "assumed"), ("\\Device\\KsecDD\\log.txt", "SUCCESS", "assumed"),
        ("<handle 0x50>\\log.txt", "SUCCESS", "assumed"),
    ]  # fmt: skip
    assert (disc["Target"], disc["Basis"]) == ("\\Device\\CdRom1\\log.txt", "forced") and WRITABLE in disc["Detail"]


@images
@every_table
def test_names_of_a_real_kernel(tmp_path, isf):
    """WoW64 leaves the last argument out, and the buffer has room for 256 letters."""
    folder = "\\Sessions\\1\\BaseNamedObjects"
    opened = {0x40: ("Key", 0xF003F, MACHINE + "\\SOFTWARE"), 0x44: ("Key", 1, "\\REGISTRY"), 0x48: ("Key", 1, "\\REGISTRY\\USER\\small"),
              0x4C: ("Directory", 0xF, folder), 0x50: ("Mutant", 1, folder + "\\one"), 0x54: ("Section", 4, None), 0x58: ("Directory", 3, "\\"),
              0x5C: ("Event", 1, None), 0x60: ("File", 1, ("\\Device\\CdRom1", "\\", "\\FileSystem\\cdfs"))}  # fmt: skip
    calls = [("NtQueryObject", handle, 1, OUT, 0x210, 0) for handle in opened]
    base = run(tmp_path, isf, make_image.make_calls(isf, bytes(0x1000), calls, opened), "windows.thaw", "--all-events")[0]
    rows = [(row["Result"], row["Basis"], row["Detail"].partition(": ")[2]) for row in base["__children"] if row["Call"] == "NtQueryObject"]
    names = [MACHINE + "\\SOFTWARE", "\\REGISTRY", None, folder, folder + "\\one", "none", "\\", "none", "\\Device\\CdRom1\\"]
    assert rows == [("SUCCESS", "image", name) if name else ("NOT_IMPLEMENTED", "unmodelled", "") for name in names]


@images
@every_table
def test_objects_of_a_real_kernel(tmp_path, isf):
    here = lambda name: SPACE + "\\" + name  # noqa: E731
    opened = {
        0x4C: ("Directory", 0xF, SPACE), 0x50: ("Mutant", 0x100000, here("one")), 0x54: ("Mutant", 1, here("one")), 0x58: ("Section", 4, here("two")),
        1: ("Mutant", None, here("theirs")), 2: ("SymbolicLink", None, (here("Global"), "\\BaseNamedObjects")), 3: ("Section", None, here("lib.dll")),
        4: ("Event", None, "\\BaseNamedObjects\\tick"), 6: ("Semaphore", None, here("count")), 5: ("SymbolicLink", None, (here("Loop"), here("Loop"))),
    }  # fmt: skip
    asked = (
        ("NtCreateMutant", "ONE", 0x100001, "OBJECT_NAME_EXISTS", "image"), ("NtCreateMutant", "one", 0x1F0001, "OBJECT_NAME_EXISTS", "assumed"),
        ("NtOpenMutant", "theirs", 1, "SUCCESS", "assumed"), ("NtOpenEvent", "Global\\tick", 2, "SUCCESS", "assumed"),
        ("NtOpenSection", "two", 4, "SUCCESS", "image"), ("NtOpenSection", "lib.dll", 4, "OBJECT_NAME_NOT_FOUND", "assumed"),
        ("NtOpenMutant", "Loop\\one", 1, "OBJECT_NAME_NOT_FOUND", "assumed"), ("NtOpenMutant", "one\\one", 1, "OBJECT_NAME_NOT_FOUND", "assumed"),
        ("NtOpenMutant", "Global", 1, "OBJECT_TYPE_MISMATCH", "image"), ("NtOpenMutant", "none", 1, "OBJECT_NAME_NOT_FOUND", "assumed"),
        ("NtOpenSemaphore", "count", 2, "SUCCESS", "assumed"),
    )  # fmt: skip
    page = b"".join(attributes(CONTEXT + 0x100 * i, name, 0x4C, 0xC0).ljust(0x100, b"\0") for i, (_, name, *_) in enumerate(asked))
    calls = [(call, OUT, access, CONTEXT + 0x100 * i, 0) for i, (call, _, access, *_) in enumerate(asked)]
    base = run(tmp_path, isf, make_image.make_calls(isf, page, calls, opened), "windows.thaw", "--branches", "0")[0]
    found = [row for row in base["__children"] if row["Target"].startswith("<handle 0x4c>")]
    rows = [(row["Call"], row["Target"], row["Result"], row["Basis"]) for row in found]
    assert "size=0x3000" in found[4]["Detail"] and "count=5" in found[-1]["Detail"]
    assert rows == [(call, f"<handle 0x4c>\\{name}", status, basis) for call, name, _, status, basis in asked]


def test_a_damaged_directory(monkeypatch):
    """Its lists do not end, and what they have cannot be read."""
    monkeypatch.setattr(thaw, "source", source, raising=False)

    class Entry:
        Object = 0x2030
        __int__ = lambda self: 0x3000  # noqa: E731

    Entry.ChainLink = Entry()
    kernel_of = lambda **broken: SimpleNamespace(context=SimpleNamespace(modules={0: objects(**broken)}), config={"kernel": 0})  # noqa: E731
    lists = SimpleNamespace(HashBuckets=[Entry()] * 37)
    gone = InvalidAddressException("primary", 0, "paged out")
    assert thaw.Thaw._listed(kernel_of(_OBJECT_DIRECTORY=lists), 0x1000) == {"a": 0x2000}
    assert thaw.Thaw._listed(kernel_of(_OBJECT_DIRECTORY=lists, _OBJECT_HEADER=gone), 0x1000) == {}
    assert thaw.Thaw._listed(kernel_of(_OBJECT_DIRECTORY=gone), 0x1000) == {}


def objects(**broken):
    """A kernel module where every object is in a directory that is itself.  ``broken``: what reading a structure gives instead."""
    info = SimpleNamespace(Name=SimpleNamespace(String="a"), Directory=0x2000)
    found = {"_OBJECT_HEADER": SimpleNamespace(InfoMask=2, NameInfo=info), **broken}

    def read(name, offset, absolute=False):
        if isinstance(found[name], Exception):
            raise found[name]
        return found[name]

    return SimpleNamespace(object=read, get_type=lambda name: SimpleNamespace(relative_child_offset=lambda name: 0x30))


def test_names_that_cannot_be_read(monkeypatch):
    monkeypatch.setattr(thaw, "source", source, raising=False)
    gone = InvalidAddressException("primary", 0, "paged out")
    path = lambda **broken: thaw.Thaw._path(objects(**broken), 0x2000)  # noqa: E731
    assert path() is None  # a directory in itself, which does not go on for ever
    assert path(_OBJECT_HEADER=gone) is None and path(_OBJECT_HEADER=SimpleNamespace(InfoMask=0)) == ""
    assert path(_OBJECT_HEADER=SimpleNamespace()) is None and path(_OBJECT_HEADER=SimpleNamespace(InfoMask=2)) is None

    class Damaged:
        """A file of which only the file system can be read."""

        Vpb = SimpleNamespace(DeviceObject=SimpleNamespace(DriverObject=SimpleNamespace(DriverName=SimpleNamespace(String="\\FileSystem\\Cdfs"))))

        def __getattr__(self, name):
            raise gone

    found = Opened("file", 0)
    thaw.Thaw._file(objects(), Damaged(), found)
    assert (found.name, found.disc) == (None, thaw.READ_ONLY)
