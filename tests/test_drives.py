"""Drive letters: which there are, their first folders, and what is told about the volumes and names of files."""
import struct

import make_image
import pytest
from fakewin import CONTEXT
from test_core import trace
from test_names import CREATE, DENIED, MISSING, OPEN, OPEN_IF, OVERWRITE, READ, WRITE, attributes, place
from test_plugin import run
from test_sync import OUT, ask, number, process, start  # noqa: F401
from test_threads import every_table, images
from thawcore import kernel
from thawcore.source import Opened, Process, Volume

SELF = (1 << 64) - 1
AT, SIZE = OUT + 0x100, OUT + 0x80  # where answers go
DISK = Volume("\\Device\\HarddiskVolume3", 7, 0x20020, "\\filesystem\\ntfs")
DISC = Volume("\\Device\\CdRom0", 2, 0x121, "\\filesystem\\cdfs")
EMPTY, STICK = Volume("\\Device\\CdRom1", 2, 0x101), Volume("\\Device\\HarddiskVolume9", 7, 0x21, "\\filesystem\\fastfat")
MANAGER = Volume("\\Device\\MountPointManager", 0x6D, 0x100)
KINDS = bytes([0, 0, 3, 5, 5, 0, 2] + [0] * 18 + [4] + [0] * 6)
LETTERS = 0b1011100 | 1 << 25, KINDS, 1 << 25  # C to E, G, and Z that only this process has
DEVICES = {"\\GLOBAL??\\C:": DISK, "\\GLOBAL??\\D:": DISC, "\\GLOBAL??\\E:": EMPTY, "\\GLOBAL??\\G:": STICK, "\\GLOBAL??\\Z:": DISK, MANAGER.name: MANAGER}
HANDLES = {
    0x40: Opened("file", 1, name=DISK.name + "\\Users\\a.txt", volume=DISK), 0x44: Opened("file", 1, name=DISK.name, volume=DISK),
    0x48: Opened("file", 1, name="\\Device\\CNG", volume=Volume("\\Device\\CNG", 0x22, 0x100)), 0x4C: Opened("file", 1, volume=DISK),
    0x50: Opened("event", 0x1F0003), 0x54: Opened("file", 1), 0x58: Opened("file", 1, volume=Volume("\\Device\\Mup", 0x14, 0x10)),
    0x5C: Opened("file", 1, name=DISC.name + "\\", disc=DISC.name, volume=DISC), 0x60: Opened("file", 1, name=DISK.name + "\\Users\\", volume=DISK),
    0x64: Opened("process", 0x1FFFFF, pid=1000), 0x68: Opened("process", 0x1000, pid=1000), 0x6C: Opened("file", 1, name=MANAGER.name, volume=MANAGER),
    0x70: Opened("file", 1, name=DISK.name + "\\PROGRA~1\\a.txt", volume=DISK), 0x74: Opened("file", 1, name=DISC.name + "\\Setup.exe", volume=DISC),
}  # fmt: skip
SUCCESS, OVERFLOW, SHORT, MISALIGNED, WRONG, VIOLATION = 0, 0x80000005, 0xC0000004, 0x80000002, 0xC000000D, 0xC0000005
UNKNOWN = 0xC0000002, "unmodelled"


@pytest.fixture
def drives(process, monkeypatch):  # noqa: F811
    source = process.source
    monkeypatch.setattr(source, "drives", lambda: LETTERS, raising=False)
    monkeypatch.setattr(source, "named", lambda name, exact: Opened("device", 0, name=DEVICES[name].name, volume=DEVICES[name]), raising=False)
    monkeypatch.setattr(source, "opened", HANDLES.get, raising=False)
    return start(process)


def told(run, call, *args):
    reply = ask(run, call, *args)
    return reply.status, reply.basis


def letters(run, handle=SELF, length=36, buffer=AT, p_length=SIZE):
    return told(run, "NtQueryInformationProcess", handle, 23, buffer, length, p_length)


# --- which letters there are ------------------------------------------------------------------------------


def test_the_letters_of_the_process(drives):
    drives.write(AT, b"\xcc" * 64)
    reply = ask(drives, "NtQueryInformationProcess", SELF, 23, AT, 36, SIZE)
    assert (reply.status, reply.basis, reply.target, reply.detail) == (0, "image", "self", "drive letters: C: D: E: G: Z:")
    assert drives.read(AT, 40) == struct.pack("<I", LETTERS[0]) + KINDS + b"\xcc" * 4 and number(drives, SIZE, 4) == 36
    drives.write(AT, b"\xcc" * 40 + bytes(4) + b"\xcc" * 4)  # the longer structure has flags at its end, and only they are read
    assert letters(drives, length=48) == (SUCCESS, "image") and number(drives, SIZE, 4) == 48
    assert drives.read(AT, 48) == struct.pack("<I", LETTERS[0]) + KINDS + b"\xcc" * 4 + bytes(4) + b"\xcc" * 4
    assert letters(drives, p_length=0) == (SUCCESS, "image")


@pytest.mark.parametrize("more, status", (
    *[({"length": length}, SHORT) for length in (0, 4, 35, 37, 40, 47, 49)], ({"buffer": AT + 2}, MISALIGNED), ({"p_length": 0x123}, VIOLATION),
    ({"buffer": 0x1230}, VIOLATION), ({"length": 40, "handle": 0}, SHORT), ({"handle": 0}, 0xC0000008), ({"handle": 0x50}, None), ({"handle": 0x64}, WRONG),
    ({"handle": 0x68}, DENIED), ({"handle": SELF - 1}, 0xC0000024), ({"handle": 0x99C}, None),
))  # fmt: skip
def test_questions_about_letters_that_fail(drives, monkeypatch, more, status):
    monkeypatch.setattr(drives.source, "processes", [Process(1000, 4, "other.exe")])
    drives.write(SIZE, b"\xcc" * 8)
    assert letters(drives, **more) == ((status, "image") if status else UNKNOWN)
    assert drives.read(SIZE, 8) == b"\xcc" * 8


def test_letters_that_are_not_known(drives, monkeypatch):
    for flags, status in ((1, UNKNOWN), (2, (WRONG, "image")), (3, (WRONG, "image"))):  # 1: only those of the process itself
        drives.write(AT, bytes(40) + struct.pack("<Q", flags))
        assert letters(drives, length=48) == status
    monkeypatch.setattr(drives.source, "drives", lambda: None)
    assert letters(drives) == UNKNOWN
    drives.write(CONTEXT, attributes(CONTEXT, "\\??\\C:\\"))
    assert place(drives, OPEN, READ) == ((MISSING, "assumed", "\\??\\C:\\"), ("file exists",))  # as before


def test_asking_for_each_letter_is_no_loop():
    """GetDriveType asks the same for A:, B:, C: and so on.  A program that waits and then looks again is in a loop."""
    code = """
    push rbx
    xor ebx, ebx
    next:
    mov r10, -1
    mov edx, 23
    mov r8, {answer}
    mov r9d, 36
    push 0
    sub rsp, 0x28
    mov eax, {NtQueryInformationProcess}
    syscall
    {between}
    add rsp, 0x30
    inc ebx
    cmp ebx, 26
    jne next
    pop rbx
    ret
    """.replace("{answer}", hex(CONTEXT))
    for between, stop, asked in (("", "thread function returned", 26), ("mov eax, {NtYieldExecution}\nsyscall", "loop: same call 4 times", 4)):
        (found,) = trace(code.replace("{between}", between), prepare=lambda source: setattr(source, "drives", lambda: LETTERS))
        assert (found.stop, [event.basis for event in found.events[:-1] if "drive letters" in event.detail]) == (stop, ["image"] * asked)


# --- the first folder of a drive --------------------------------------------------------------------------


def opened(run, name, disposition=OPEN, access=0x100001, root=0):
    run.write(CONTEXT, attributes(CONTEXT, name, root))
    (status, basis, _), asked = place(run, disposition, access)
    return status, basis, asked


@pytest.mark.parametrize("name", ["\\??\\C:\\", "\\??\\c:\\", "\\DosDevices\\C:\\", "\\GLOBAL??\\G:\\", "\\??\\Z:\\", "\\??\\D:\\"])
def test_the_first_folder_is_there(drives, name):
    for disposition in (None, OPEN, OPEN_IF):
        drives.world.handles.clear()
        assert opened(drives, name, disposition) == (SUCCESS, "assumed", ())
        assert (drives.world.files, [made.name for made in drives.world.handles.values()]) == ({}, [name])
        assert (number(drives, OUT + 16), number(drives, OUT + 24)) == (0, 1)
    handle = number(drives)
    assert told(drives, "NtQueryInformationFile", handle, OUT + 16, AT, 24, 5) == (0, "assumed") and drives.read(AT + 21, 1) == b"\1"  # Directory
    for call, *more in (("NtQueryDirectoryFile", 0, 0, 0), ("NtQueryDirectoryFileEx", 0, 0)):  # what is in it is still not known
        assert told(drives, call, handle, 0, 0, 0, OUT + 16, AT, 0x100, 3, *more) == (0x80000006, "assumed")


def test_other_names_are_as_before(drives):
    missing = (MISSING, "assumed", ("file exists",))
    for name in ("\\??\\A:\\", "\\??\\C:", "\\??\\C:\\a.txt", "\\??\\C:\\\\", "\\??\\CC:\\", "\\??\\1:\\", "\\??\\C", "C:\\"):
        assert opened(drives, name) == missing, name
    assert opened(drives, "\\??\\C:", CREATE, WRITE)[:2] == (0, "assumed")  # the volume itself is another thing than its first folder
    assert opened(drives, "\\??\\C:\\") == (0, "assumed", ()) and drives.world.files == {"\\??\\c:": b""}
    drives.world.files.clear()
    assert opened(drives, "\\??\\C:\\") == (0, "assumed", ()) and opened(drives, "\\??\\C:") == missing


def test_first_folders_that_cannot_be_opened(drives):
    for name, disposition, access, answer in (
        ("\\??\\E:\\", OPEN, READ, UNKNOWN), ("\\??\\C:\\", CREATE, READ, UNKNOWN), ("\\??\\C:\\", OVERWRITE, READ, UNKNOWN),  # nothing is mounted on E:
        ("\\??\\D:\\", OPEN, WRITE, (DENIED, "image")), ("\\??\\C:\\", OPEN, WRITE, (0, "assumed")),
    ):  # fmt: skip
        assert opened(drives, name, disposition, access) == (*answer, ())
    drives.world.handles.clear()
    drives.write(CONTEXT, attributes(CONTEXT, "\\??\\C:\\"))
    assert told(drives, "NtOpenFile", OUT, READ, CONTEXT, OUT + 16, 0, 0x60) == (0xC00000BA, "image")  # it has to be a file
    assert told(drives, "NtCreateFile", OUT, READ, CONTEXT, OUT + 16, 0, 0, 0, OPEN, 0x60) == (0xC00000BA, "image")
    assert (drives.world.handles, number(drives, OUT + 16)) == ({}, 0xC00000BA)


def test_names_below_a_first_folder(drives):
    opened(drives, "\\??\\C:\\")
    folder = number(drives)
    drives.write(CONTEXT, attributes(CONTEXT, "Users\\a.txt", folder))
    assert place(drives, OPEN, READ) == ((MISSING, "assumed", "\\??\\C:\\Users\\a.txt"), ("file exists",))
    assert opened(drives, "", root=folder) == (0, "assumed", ())


def test_attributes_of_a_first_folder(drives):
    drives.write(CONTEXT, attributes(CONTEXT, "\\??\\C:\\"))
    for call, at in (("NtQueryAttributesFile", 32), ("NtQueryFullAttributesFile", 48)):
        assert kernel.alternatives(kernel.Call(call, drives, [CONTEXT, AT] + [0] * 10)) == ()
        assert told(drives, call, CONTEXT, AT) == (0, "assumed") and number(drives, AT + at, 4) == 0x16
    assert drives.world.files == {}


# --- names and volumes ------------------------------------------------------------------------------------


def name_of(run, handle, length=0x200, kind=9):
    run.write(AT, b"\xcc" * 0x200)
    status, basis = told(run, "NtQueryInformationFile", handle, OUT + 16, AT, length, kind)
    size = number(run, OUT + 24) if status in (SUCCESS, OVERFLOW) else 0
    assert size in (0, 4 + number(run, AT, 4)) or status == OVERFLOW
    return status, basis, run.read(AT + 4, size - 4).decode("utf-16-le") if size else ""


def test_names_of_files(drives):
    opened(drives, "\\??\\C:\\")
    root = number(drives)
    assert name_of(drives, root) == (0, "assumed", "\\") and name_of(drives, 0x40) == name_of(drives, 0x43) == (0, "image", "\\Users\\a.txt")
    assert name_of(drives, 0x60) == (0, "image", "\\Users") and name_of(drives, 0x5C) == (0, "image", "\\")
    opened(drives, "\\??\\G:\\New.txt", CREATE)
    assert name_of(drives, number(drives)) == (0, "assumed", "\\New.txt")
    opened(drives, "b.txt", CREATE, root=0x60)
    assert name_of(drives, number(drives)) == (0, "assumed", "\\Users\\b.txt")
    for length, part in ((8, "\\U"), (9, "\\U"), (27, "\\Users\\a.tx")):
        assert name_of(drives, 0x40, length) == (OVERFLOW, "image", part)
        assert (number(drives, OUT + 16, 4) & 0xFFFFFFFF, number(drives, AT, 4), drives.read(AT + 4 + 2 * len(part), 2)) == (OVERFLOW, 24, b"\xcc\xcc")
    assert name_of(drives, 0x40, 28) == (0, "image", "\\Users\\a.txt")


def test_names_and_volumes_that_are_not_known(drives):
    about = lambda handle, kind: told(drives, "NtQueryVolumeInformationFile", handle, OUT + 16, AT, 0x40, kind)  # noqa: E731
    made = []
    for name in ("\\??\\Z:\\a.txt", "\\Device\\NamedPipe\\a", "\\??\\PIPE\\a", "\\??\\C:", "\\??\\X:\\a.txt"):
        opened(drives, name, CREATE)
        made.append(number(drives))
    opened(drives, "\\Device\\Afd\\Endpoint", CREATE)
    socket = number(drives)
    for handle in (*made, socket, 0x44, 0x48, 0x4C, 0x54, 0x58, 0x99C):
        assert name_of(drives, handle)[:2] == UNKNOWN, hex(handle)
    for kind in (4, 5):
        assert {about(handle, kind) for handle in (*made[:3], made[4], socket, 0x54, 0x58, 0x99C)} == {UNKNOWN}
    assert about(0x48, 5) == about(0x5C, 5) == UNKNOWN  # no file system, and one whose answer is not known
    assert about(0x44, 5) == about(made[3], 5) == UNKNOWN and about(0x44, 4)[0] == about(made[3], 4)[0] == 0  # the volume itself
    assert {about(0x40, kind) for kind in (0, 1, 2, 3, 6, 7, 11, 99)} == {UNKNOWN}


def test_what_volumes_are(drives):
    opened(drives, "\\??\\C:\\")
    root = number(drives)
    for handle, basis, kind, traits in (
        (root, "assumed", 7, 0x20020), (0x40, "image", 7, 0x20020), (0x5F, "image", 2, 0x121), (0x48, "image", 0x22, 0x100), (0x4C, "image", 7, 0x20020),
    ):  # fmt: skip
        drives.write(AT, b"\xcc" * 0x40)
        assert told(drives, "NtQueryVolumeInformationFile", handle, OUT + 16, AT, 0x40, 4) == (0, basis)
        assert drives.read(AT, 12) == struct.pack("<II", kind, traits) + b"\xcc" * 4 and number(drives, OUT + 24) == 8
    full = struct.pack("<III", 0x1C4020F, 255, 8) + "NTFS".encode("utf-16-le")
    for length, size in ((0x40, 20), (20, 20), (19, 19), (16, 16)):
        drives.write(AT, b"\xcc" * 0x40)
        assert told(drives, "NtQueryVolumeInformationFile", root, OUT + 16, AT, length, 5) == (0 if size == 20 else OVERFLOW, "assumed")
        expected = full[:8] + struct.pack("<I", size - 12) + full[12:size]
        assert drives.read(AT, 24) == expected.ljust(24, b"\xcc") and number(drives, OUT + 24) == size


@pytest.mark.parametrize("call, kind, least", (
    ("NtQueryInformationFile", 9, 8), ("NtQueryInformationFile", 48, 8), ("NtQueryVolumeInformationFile", 4, 8), ("NtQueryVolumeInformationFile", 5, 16),
))  # fmt: skip
def test_questions_about_files_that_fail(drives, call, kind, least):
    for handle, p_status, buffer, length, status in (
        (0, 0, 0, least - 1, SHORT), (0, 0, AT + 1, least, VIOLATION), (0, OUT, AT + 1, least, MISALIGNED), (0, OUT, 0x1230, least, VIOLATION),
        (0, OUT, AT, least, 0xC0000008), (0x64, OUT, AT, least, 0xC0000024), (SELF - 1, OUT, AT, least, 0xC0000024),
        (SELF, OUT, AT, least, 0xC0000024),
    ):  # fmt: skip
        assert told(drives, call, handle, p_status, buffer, length, kind) == (status, "image"), (handle, status)


def test_full_names_of_files(drives):
    """GetFinalPathNameByHandle asks for both names.  A short one, such as PROGRA~1, cannot be made long without the disk."""
    assert name_of(drives, 0x40, kind=48) == (0, "assumed", "\\Users\\a.txt") and name_of(drives, 0x60, kind=48) == (0, "assumed", "\\Users")
    assert name_of(drives, 0x40, 9, kind=48) == (OVERFLOW, "assumed", "\\U")
    assert name_of(drives, 0x70) == (0, "image", "\\PROGRA~1\\a.txt") and name_of(drives, 0x70, kind=48)[:2] == UNKNOWN
    assert name_of(drives, 0x44, kind=48)[:2] == name_of(drives, 0x58, kind=48)[:2] == UNKNOWN  # a volume, a file in the network
    assert name_of(drives, 0x74) == (0, "image", "\\Setup.exe") and name_of(drives, 0x74, kind=48)[:2] == (WRONG, "image")  # CDFS does not know that question
    opened(drives, "\\??\\C:\\")
    assert name_of(drives, number(drives), kind=48)[:2] == (WRONG, "assumed")  # and NTFS does not answer it for its first folder


# --- the device that knows the letter of a volume ---------------------------------------------------------

QUESTION, NO_FOLDER = 0x6D0030, 0xC0000103


def letter(run, device, handle=0x6C, room=0x210, length=None, size=None):
    """The answer to IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH as (status, basis, detail), and what is in the buffer."""
    text = device.encode("utf-16-le")
    run.write(CONTEXT + 0x400, struct.pack("<H", len(text) if size is None else size) + text)
    run.write(OUT, b"\xcc" * 0x200)
    length = 2 + len(text) if length is None else length
    reply = ask(run, "NtDeviceIoControlFile", handle, 0, 0, 0, OUT + 16, QUESTION, CONTEXT + 0x400, length, AT, room)
    return (reply.status, reply.basis, reply.detail), run.read(AT, 16)


@pytest.mark.parametrize("prefix", ("\\??\\", "\\DosDevices\\", "\\GLOBAL??\\", "\\Device\\"))
def test_the_mount_manager_can_be_opened(drives, monkeypatch, prefix):
    for disposition in (None, OPEN):
        assert opened(drives, prefix + "mountPointManager", disposition, 0x100080) == (SUCCESS, "assumed", ())
        assert (number(drives, OUT + 16), number(drives, OUT + 24), drives.world.files) == (0, 0, {})
        handle = number(drives)
        assert letter(drives, STICK.name, handle)[0] == (0, "image", f"drive letter of {STICK.name}: G:")
    args = [OUT, 0x100080, CONTEXT, OUT + 16, 0, 0, 0, OPEN, 1, 0, 0]
    assert told(drives, "NtCreateFile", *args) == told(drives, "NtOpenFile", *args[:5], 1) == (NO_FOLDER, "image")
    monkeypatch.setattr(drives.source, "named", lambda *_: None)  # an image without it: as before
    there = (0, "assumed", ()) if prefix == "\\Device\\" else (MISSING, "assumed", ("file exists",))
    assert opened(drives, prefix + "MountPointManager", OPEN, 0x100080) == there
    assert letter(drives, STICK.name, handle)[0][:2] == UNKNOWN


def test_the_letter_of_a_volume(drives):
    for device, name in ((DISK.name, "C"), (DISC.name, "D"), (EMPTY.name, "E"), (STICK.name.upper(), "G")):
        for handle, room in ((0x6C, 0x210), (0x6F, 12)):
            expected = struct.pack("<I", 8) + f"{name}:\0\0".encode("utf-16-le") + b"\xcc" * 4
            assert letter(drives, device, handle, room) == ((0, "image", f"drive letter of {device}: {name}:"), expected)
            assert (number(drives, OUT + 16, 4), number(drives, OUT + 24)) == (0, 12)
    for room in (4, 11):  # only the size that is needed, and the caller asks again
        reply, data = letter(drives, STICK.name, room=room)
        assert (reply[:2], data) == ((OVERFLOW, "image"), struct.pack("<I", 8) + b"\xcc" * 12) and number(drives, OUT + 24) == 4


def test_letters_of_volumes_that_are_not_told(drives, monkeypatch):
    for device in ("\\Device\\HarddiskVolume7", "\\Device\\Mup", STICK.name + "\\"):
        assert letter(drives, device) == ((*UNKNOWN, f"drive letter of {device}"), b"\xcc" * 16)
    for more in ({"length": 0}, {"length": 3}, {"length": 47}, {"size": 3}, {"size": 0x40}, {"room": 3}, {"room": 0}):
        assert letter(drives, STICK.name, **more)[0][:2] == (WRONG, "image"), more
    assert letter(drives, "", length=4)[0][:2] == UNKNOWN
    for handle in (0x40, 0x48, 0x50, 0x99C):  # not that device
        assert letter(drives, STICK.name, handle)[0][:2] == UNKNOWN
    monkeypatch.setitem(DEVICES, "\\GLOBAL??\\E:", STICK)  # DefineDosDevice can give a volume a second one
    assert letter(drives, STICK.name)[0][:2] == UNKNOWN
    monkeypatch.setattr(drives.source, "drives", lambda: None)
    assert letter(drives, DISK.name)[0][:2] == UNKNOWN


def test_to_ask_for_the_letters_of_many_files_is_no_loop():
    """GetFinalPathNameByHandle opens the device for each file.  A program may do so for many, and more than once."""
    code = f"""
    push rbx
    mov ebx, 20
    next:
    push 0
    push 0
    push 0
    push 1
    push 3
    push 0
    push 0
    sub rsp, 0x20
    mov r10, {OUT:#x}
    mov edx, 0x100080
    mov r8, {CONTEXT:#x}
    mov r9, {OUT + 16:#x}
    mov eax, {{NtCreateFile}}
    syscall
    add rsp, 0x58
    mov r10, [{OUT:#x}]
    mov eax, {{NtClose}}
    syscall
    dec ebx
    jnz next
    pop rbx
    ret
    """

    def prepare(source):
        source.place(CONTEXT, attributes(CONTEXT, "\\??\\MountPointManager").ljust(0x1000, b"\0"))
        source.named = lambda name, exact: Opened("device", 0, name=name, volume=MANAGER)

    (found,) = trace(code, prepare=prepare)
    assert found.stop == "thread function returned" and [event.result for event in found.events[:-1]] == ["SUCCESS"] * 40


# --- what is read from the image --------------------------------------------------------------------------

ROOT = "\\GLOBAL??\\"
LINKS = {
    1: ("SymbolicLink", None, (ROOT + "C:", DISK.name)), 2: ("SymbolicLink", None, (ROOT + "D:", DISC.name)),
    3: ("SymbolicLink", None, (ROOT + "E:", EMPTY.name)), 4: ("Device", None, (DISK.name, "\\FileSystem\\Ntfs")),
    5: ("Device", None, (DISC.name, "\\FileSystem\\cdfs")), 6: ("Device", None, (EMPTY.name, "")),
}  # fmt: skip
SHARED = {"C": 3, "D": 5, "E": 5}


def rows(tmp_path, isf, calls, page, opened, drives, *more):  # noqa: F811
    image = make_image.make_calls(isf, page, calls, opened, **({"drives": drives} if drives else {}))
    base = run(tmp_path, isf, image, "windows.thaw", "--branches", "0", "--all-events", *more)[0]
    names = {name for name, *_ in calls}
    return [(row["Target"], row["Result"], row["Basis"], row["Detail"]) for row in base["__children"] if row["Call"] in names]


@images
@every_table
def test_letters_of_a_real_kernel(tmp_path, isf):
    calls = [("NtQueryInformationProcess", SELF, 23, OUT, 36, 0), ("NtWriteFile", 0x40, 0, 0, 0, AT, OUT, 36, 0, 0)]
    for drives, expected, kinds in (
        (({"Z": 4, "D": 2}, SHARED), "C: D: E: Z:", {2: 3, 3: 2, 4: 5, 25: 4}), ((SHARED, SHARED), "C: D: E:", {2: 3, 3: 5, 4: 5}),
        (({}, SHARED), "C: D: E:", {2: 3, 3: 5, 4: 5}), (({}, {}), "none", {}),
    ):  # fmt: skip
        found = rows(tmp_path, isf, calls, bytes(0x1000), LINKS, drives, "--dump")
        assert found[0] == ("self", "SUCCESS", "image", f"drive letters: {expected}")
        (written,) = tmp_path.glob("pid.*.dmp")  # what the program got: a bit for each letter, and what kind of drive it is
        assert written.read_bytes() == struct.pack("<I", sum(1 << i for i in kinds)) + bytes(kinds.get(i, 0) for i in range(32))
        written.unlink()
    assert rows(tmp_path, isf, calls[:1], bytes(0x1000), LINKS, None) == [("self", "NOT_IMPLEMENTED", "unmodelled", "drive letters")]


@images
@every_table
def test_volumes_of_a_real_kernel(tmp_path, isf):
    opened = {**LINKS, 0x40: ("File", 1, (DISK.name, "\\Users\\a.txt", "\\FileSystem\\Ntfs")), 0x44: ("File", 1, ("\\Device\\KsecDD", "", ""))}
    page = b"".join(attributes(CONTEXT + 0x100 * i, f"\\??\\{letter}:\\").ljust(0x100, b"\0") for i, letter in enumerate("CDEZ"))
    calls = [("NtOpenFile", OUT, READ, CONTEXT + 0x100 * i, OUT + 16, 0, 0x21) for i in range(4)]
    found = rows(tmp_path, isf, calls, page, opened, ({"Z": 4}, SHARED))
    assert [(name[4:6], status, basis) for name, status, basis, _ in found] == [
        ("C:", "SUCCESS", "assumed"), ("D:", "SUCCESS", "assumed"), ("E:", "NOT_IMPLEMENTED", "unmodelled"), ("Z:", "SUCCESS", "assumed"),
    ]  # fmt: skip
    calls = [("NtQueryVolumeInformationFile", handle, OUT, AT, 0x40, kind) for handle in (0x40, 0x44) for kind in (4, 5)]
    found = rows(tmp_path, isf, [*calls, ("NtQueryInformationFile", 0x40, OUT, AT, 0x40, 9)], bytes(0x1000), opened, (SHARED, SHARED))
    assert [row[1:] for row in found] == [
        ("SUCCESS", "image", "device: type=0x7 characteristics=0x20020"),
        ("SUCCESS", "assumed", "file system: NTFS, flags=0x1c4020f (others depend on the volume)"),
        ("SUCCESS", "image", "device: type=0x7 characteristics=0x20000"), ("NOT_IMPLEMENTED", "unmodelled", "file system"),
        ("SUCCESS", "image", "name: \\Users\\a.txt"),
    ]  # fmt: skip


# --- a file that exploration puts into a folder -----------------------------------------------------------

LISTED = ("folder has a file",)


@images
@every_table
def test_letter_of_a_volume_of_a_real_kernel(tmp_path, isf):
    opened = {**LINKS, 7: ("Device", None, (MANAGER.name, "\\Driver\\mountmgr")), 0x40: ("File", 1, (DISK.name, "\\Users\\a.txt", "\\FileSystem\\Ntfs"))}
    device = DISK.name.encode("utf-16-le")
    page = attributes(CONTEXT, "\\??\\MountPointManager").ljust(0x100, b"\0") + struct.pack("<H", len(device)) + device
    calls = [
        ("NtOpenFile", OUT, 0x100080, CONTEXT, OUT + 16, 3, 0x40), ("NtQueryInformationFile", 0x40, OUT + 16, AT, 0x40, 48),
        ("NtDeviceIoControlFile", 0x70000, 0, 0, 0, OUT + 16, QUESTION, CONTEXT + 0x100, 2 + len(device), AT, 0x40),
    ]  # fmt: skip
    found = rows(tmp_path, isf, calls, page, opened, (SHARED, SHARED))
    name = "\\??\\MountPointManager"
    assert [row[:3] for row in found] == [(name, "SUCCESS", "assumed"), ("<handle 0x40>", "SUCCESS", "assumed"), (name, "SUCCESS", "image")]
    assert [row[3] for row in found[1:]] == ["full name: \\Users\\a.txt", f"drive letter of {DISK.name}: C:"]
    del opened[7]
    assert rows(tmp_path, isf, calls[:1], page, opened, (SHARED, SHARED))[0][:3] == (name, "OBJECT_NAME_NOT_FOUND", "assumed")


def listing(run, handle, pattern="", kind=3, length=0x200, again=False, choice=None, call="NtQueryDirectoryFileEx"):
    """One entry of a folder: how it ended, the name and the size of the file, and what could be different."""
    text = pattern.encode("utf-16-le")
    run.write(CONTEXT + 0x400, struct.pack("<HHIQ", len(text), len(text), 0, CONTEXT + 0x410) + text)
    run.write(AT, b"\xcc" * 0x300)
    more = [2 | again, CONTEXT + 0x400 if pattern else 0] if call.endswith("Ex") else [1, CONTEXT + 0x400 if pattern else 0, int(again)]
    args = [handle, 0, 0, 0, OUT + 16, AT, length, kind, *more]
    asked = kernel.alternatives(kernel.Call(call, run, args + [0] * 4))
    reply = kernel.answer(kernel.Call(call, run, args + [0] * 4, choice))
    name = {1: 0x40, 2: 0x44, 3: 0x5E, 12: 0xC, 0x25: 0x68, 0x26: 0x50}.get(kind, 0)
    size = number(run, AT + (8 if kind == 12 else 0x3C), 4) if not reply.status else 0
    assert reply.status or number(run, OUT + 24) == name + size and run.read(AT + name + size, 2) == b"\xcc\xcc"
    return reply.status, reply.basis, run.read(AT + name, size).decode("utf-16-le") if size else "", asked


EMPTY_FOLDER = 0x80000006, "assumed", ""


@pytest.mark.parametrize("call", ["NtQueryDirectoryFile", "NtQueryDirectoryFileEx"])
def test_a_folder_can_have_a_file(drives, call):
    opened(drives, "\\??\\C:\\")
    folder = number(drives)
    assert listing(drives, folder, "*", call=call) == (*EMPTY_FOLDER, LISTED) and drives.world.files == {}
    assert listing(drives, folder, "*", call=call, choice=LISTED[0]) == (0, "forced", "made-up.exe", LISTED)
    assert drives.read(AT, 0x40) == struct.pack("<II32sQQII", 0, 0, bytes(32), 64, 0x1000, 0x80, 22)
    assert listing(drives, folder, call=call) == (*EMPTY_FOLDER, ())  # it was the only one
    assert listing(drives, folder, "*", again=True, call=call) == (0, "forced", "made-up.exe", ())
    opened(drives, "\\??\\c:\\")  # the same folder once more
    assert listing(drives, number(drives), "*", call=call) == (0, "forced", "made-up.exe", ())
    assert opened(drives, "\\??\\C:\\MADE-UP.exe", access=0xC0000000) == (0, "assumed", ())
    assert told(drives, "NtReadFile", number(drives), 0, 0, 0, OUT + 16, AT, 0x100, 0) == (0, "forced") and drives.read(AT, 64) == b"A" * 64
    drives.write(CONTEXT, attributes(CONTEXT, "\\??\\C:\\made-up.exe"))
    assert told(drives, "NtDeleteFile", CONTEXT)[0] == 0 and listing(drives, folder, "*", again=True, call=call) == (*EMPTY_FOLDER, ())


@pytest.mark.parametrize("pattern, name", (
    ("", "made-up.exe"), ("*.*", "made-up.exe"), ("<", "made-up.exe"), ("*.docx", "made-up.docx"), ("<.txt", "made-up.txt"),
    ("a>?\"b", "axx.b"), ("Key.dat", "Key.dat"),
))  # fmt: skip
def test_the_file_is_one_that_was_looked_for(drives, pattern, name):
    opened(drives, "\\??\\C:\\")
    for kind in (1, 2, 3, 12, 0x25, 0x26):
        drives.world.listed.clear()
        assert listing(drives, number(drives), pattern, kind, again=True, choice=LISTED[0])[:3] == (0, "forced", name)
    assert set(drives.world.files) == {"\\??\\c:\\" + name.lower()}


def test_folders_without_that_question(drives):
    opened(drives, "\\??\\C:\\")
    folder = number(drives)
    for more in ({"kind": 5}, {"length": 0x5E + 21}, {"handle": 0x60}, {"handle": 0x99C}, {"pattern": "a" * 256, "length": 0x300}):
        assert listing(drives, **{"handle": folder, "pattern": "*", **more}) == (*EMPTY_FOLDER, ()), more
    assert listing(drives, folder, "*", length=0x5E + 22)[3] == LISTED
