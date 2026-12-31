# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Files, directories and sockets."""

import re
import struct
from string import ascii_uppercase
from typing import List, Optional, Tuple

from ..source import Volume
from .base import (
    ACCESS_DENIED, ACCESS_VIOLATION, ASSUMED, CONNECTION_REFUSED, END_OF_FILE, FORCED, IMAGE, INFO_LENGTH_MISMATCH,
    INVALID_PARAMETER, MAX_DATA, NO_MORE_FILES, NOT_FOUND, NOT_IMPLEMENTED, PENDING, PIPE_BROKEN, SUCCESS, SUPPLIED,
    SELF_PROCESS, SYNTHETIC_HANDLE, TYPE_MISMATCH, UNMODELLED, Answer, Call, acknowledge, bad_handle, key, mapped,
)  # fmt: skip
from .request import CLIENT_CONNECTS, client

BUFFER_TOO_SMALL, IS_A_DIRECTORY = 0xC0000023, 0xC00000BA
DATATYPE_MISALIGNMENT, BUFFER_OVERFLOW, NOT_A_DIRECTORY = 0x80000002, 0x80000005, 0xC0000103
DRIVE = re.compile(r"\\(?:\?\?|DosDevices|GLOBAL\?\?)\\([A-Z]):(\\.*)?", re.IGNORECASE | re.DOTALL)
CDFS, NTFS = "\\filesystem\\cdfs", "\\filesystem\\ntfs"
A_FOLDER, NOT_A_FOLDER = 1, 0x40  # options of NtOpenFile and NtCreateFile
NETWORK = 0x14  # DeviceType of a network drive
FILE_NAME, FULL_NAME, DEVICE, SYSTEM = 9, 48, 4, 5  # what is asked about a file, and about the volume that it is on
SHORTENED = re.compile(r"~\d")  # in the short name that NTFS gives to a file with a long one
NTFS_TRAITS = 0x1C4020F  # what NTFS says of every volume, others depend on the volume
SYNTHETIC_FILE = b"A" * 64  # content of a file that exploration made exist
FILE_LISTED = "folder has a file"
PIPES = "\\Device\\NamedPipe"  # the device that all pipes are on
PIPE_WRITTEN, PIPE_CLOSED = "other end writes", "other end is closed"
# How a folder is listed: class -> where the name of a file is in its entry
ENTRIES = {1: 0x40, 2: 0x44, 3: 0x5E, 12: 0xC, 0x25: 0x68, 0x26: 0x50}
WILDCARDS = str.maketrans({"*": "made-up", "<": "made-up", "?": "x", ">": "x", '"': "."})  # the last three are those of DOS
TDI_RECEIVE_PEEK = 0x80
AFD = {
    0x12003: "bind", 0x12007: "connect", 0x1200B: "listen", 0x12010: "accept", 0x12017: "recv",
    0x1201B: "recvfrom", 0x1201F: "send", 0x12023: "sendto", 0x12024: "select", 0x1207B: "getinfo",
    0x12047: "setcontext", 0x120BF: "transport ioctl",
}  # fmt: skip
# What cannot be asked for on a disc: writing data, more data, attributes or their extension, deleting it or files
# in it, changing who may use it, GENERIC_WRITE and GENERIC_ALL
CHANGES = 0x50050156
NEXT_CONNECTION, QUERY_HANDLES = 0x1200C, 0x12037
# The device that knows which drive letter a volume has, and the question for it (IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH)
MOUNT_MANAGER = re.compile(r"\\(?:\?\?|DosDevices|GLOBAL\?\?|Device)\\MountPointManager", re.IGNORECASE)
LETTER_OF_VOLUME = 0x6D0030
AVAILABLE = 0x12033  # how much there is to receive, for ioctlsocket(FIONREAD); only a supplied reply can tell


def _drive(c: Call, name: str) -> Tuple[str, str]:
    """The drive that a full name is on, if the image has it, and what follows."""
    found = DRIVE.fullmatch(name)
    known = found and c.engine.source.drives()
    if not known or not known[0] >> ord(found[1].upper()) - 65 & 1:
        return "", ""
    return found[1].upper(), found[2] or ""


def _is_drive(c: Call, name: str) -> bool:
    """Whether it is the first folder of a drive.  Without the last letter it would be the drive itself."""
    return _drive(c, name)[1] == "\\"


def _volume(c: Call, letter: str) -> Optional[Volume]:
    """What a drive letter stands for.  Letters that only some processes have are for folders and network drives."""
    known = c.engine.source.drives()
    if not letter or known[2] >> ord(letter) - 65 & 1:
        return None
    there = c.engine.source.named(f"\\GLOBAL??\\{letter}:", False)
    return there and there.volume


def _place(c: Call, handle: int) -> Tuple[Optional[Volume], str]:
    """The volume that an open file is on, None if that is not known, and the name of the file there, "" if not known."""
    known = c.world.handles.get(handle)
    if known and not known.folder:
        letter, name = _drive(c, known.name) if known.kind == "file" else ("", "")
        return _volume(c, letter), name
    there = c.engine.source.opened(known.folder if known else handle & ~3) if known or handle < SYNTHETIC_HANDLE else None
    if not there or not there.volume:
        return None, ""
    name, device = (known or there).name or "", there.volume.name
    return there.volume, name[len(device) :] if device and name.startswith(device + "\\") else ""


def _is_mount_manager(c: Call, name: str) -> bool:
    return bool(MOUNT_MANAGER.fullmatch(name) and c.engine.source.named("\\Device\\MountPointManager", False))


def _file_missing(c: Call) -> Optional[str]:
    """Name of the file, if the baseline would report it as missing."""
    position = {"NtOpenFile": 2, "NtCreateFile": 2}.get(c.name, 0)
    name = c.object_name(c.args[position])
    lowered = key(name)
    if not name or lowered in c.world.files or lowered.startswith("\\device\\") and not c.root(c.args[position]):
        return None
    if _is_drive(c, name) or _is_mount_manager(c, name):
        return None
    if c.name == "NtCreateFile" and c.args[7] in (0, 2, 3, 5):
        return None  # the call creates it
    return name


# source: cdfs.sys 26100 (CdCommonCreate), of which Microsoft has published the source (filesys/cdfs/create.c)
def _refused(c: Call) -> Optional[Tuple[int, str, str]]:
    """Status, basis and what to ask instead, if the call is about a file on a disc that can only be read."""
    folder = c.folder(c.args[2])
    if not folder or not folder.disc or key(folder.disc) in c.world.objects:
        return None
    disposition = c.args[7] if c.name == "NtCreateFile" else 1
    changes, exists = disposition == 4 or c.args[1] & CHANGES, key(c.object_name(c.args[2])) in c.world.files
    if disposition in (0, 2, 5) or changes and (exists or disposition == 3):
        return ACCESS_DENIED, IMAGE, "disc is writable"
    if exists:
        return None
    if disposition == 3:
        return ACCESS_DENIED, ASSUMED, "file exists"
    return NOT_FOUND, ASSUMED, "writable file exists" if changes else "file exists"


def _open_drive(c: Call, name: str, detail: str) -> Answer:
    """The first folder of a drive is always there.  What else it has is not known."""
    p_handle, access, _, p_status = c.args[:4]
    disposition, options = (c.args[7], c.args[8]) if c.name == "NtCreateFile" else (1, c.args[5])
    volume, status, basis = _volume(c, _drive(c, name)[0]), SUCCESS, ASSUMED
    if disposition not in (1, 3) or volume and not volume.system:  # to be made anew, or nothing is mounted there
        return Answer(NOT_IMPLEMENTED, UNMODELLED, name, detail)
    if options & NOT_A_FOLDER:
        status, basis = IS_A_DIRECTORY, IMAGE
    elif volume and volume.system == CDFS and access & CHANGES:
        status, basis = ACCESS_DENIED, IMAGE
    else:
        c.new_handle(p_handle, "file", name)
        detail += " the drive is in the image" + ", rights are not checked" * bool(access & CHANGES)
    c.io_status(p_status, status, int(not status))
    return Answer(status, basis, name, detail)


# source: mountmgr.sys 26100 (MountMgrCreateClose)
def _open_mount_manager(c: Call, name: str, detail: str) -> Answer:
    options = c.args[8] if c.name == "NtCreateFile" else c.args[5]
    if options & A_FOLDER:
        return Answer(NOT_A_DIRECTORY, IMAGE, name, detail)
    value = c.new_handle(c.args[0], "file", name)
    c.io_status(c.args[3], SUCCESS)
    # Windows opens it for each file that a program asks about.  With the number of the handle that is not taken for a loop
    detail += " the device is in the image, rights are not checked"
    return Answer(SUCCESS, ASSUMED, name, detail, position=value)


def open_file(c: Call) -> Answer:
    p_handle, access, attributes, p_status = c.args[:4]
    name = c.object_name(attributes)
    lowered = key(name)
    verb = "open"
    if c.name == "NtCreateFile":
        disposition = c.args[7]
        verb = {0: "supersede", 1: "open", 2: "create", 3: "open-or-create", 4: "overwrite", 5: "overwrite-or-create"}
        verb = verb.get(disposition, str(disposition))
    detail = f"{verb} access={access:#x}"
    if _is_drive(c, name):
        return _open_drive(c, name, detail)
    if _is_mount_manager(c, name):
        return _open_mount_manager(c, name, detail)
    refused = _refused(c)
    if refused and not c.choice:
        c.io_status(p_status, refused[0])
        return Answer(refused[0], refused[1], name, detail + " on a disc that can only be read")
    if refused and "writable" in c.choice:
        c.world.objects[key(c.folder(attributes).disc)] = "device"  # also for the files that come later
    missing = _file_missing(c) is not None
    if missing and not c.choice:
        c.io_status(p_status, NOT_FOUND)
        return c.assume(NOT_FOUND, target=name, detail=detail)
    if c.choice and c.choice.endswith("exists"):
        c.world.files[lowered] = SYNTHETIC_FILE
    elif lowered not in c.world.files or verb.startswith(("supersede", "overwrite")):
        c.world.files[lowered] = b""
    c.new_handle(p_handle, "socket" if lowered.startswith("\\device\\afd") else "file", name, c.root(attributes))
    c.io_status(p_status, SUCCESS, 1)
    return c.assume(SUCCESS, target=name, detail=detail)


def file_attributes(c: Call) -> Answer:
    name = c.object_name(c.args[0])
    if c.choice:
        c.world.files[key(name)] = SYNTHETIC_FILE
    content, traits, size = c.world.files.get(key(name)), 0x80, 0x1000
    if _is_drive(c, name):  # a hidden folder of the system
        content, traits, size = b"", 0x16, 0
    if content is None:
        return c.assume(NOT_FOUND, target=name)
    times = bytes(32)
    if "Full" in c.name:
        c.write(c.args[1], times + struct.pack("<QQII", size, len(content), traits, 0))
    else:
        c.write(c.args[1], times + struct.pack("<II", traits, 0))
    return c.assume(SUCCESS, target=name)


def _waits_for_pipe(c: Call) -> bool:
    """Whether the call reads from a pipe of the image and does not return before there is data.

    With a position it may return at once: ReadFile gives one if the program wants to go on while it reads (OVERLAPPED).
    Sockets are devices of the same type (GetFileType calls both a pipe), so only the name tells."""
    if c.args[7] or c.args[0] >= SYNTHETIC_HANDLE:
        return False
    there = c.engine.source.opened(c.args[0] & ~3)
    return bool(there and there.volume and there.volume.name == PIPES)


# source: npfs.sys 26100 (NpFsdRead: no data and both ends open: pending; no data and the other end closed: PIPE_BROKEN;
# it never returns END_OF_FILE); documentation of ReadFile
def _read_pipe(c: Call) -> Answer:
    """What the other end writes is not in the image, and the state of the pipe is not looked at.

    The action tells the call of a branch from that of the baseline, so that the branch shows it, too."""
    name, detail = c.handle(c.args[0]), f"length={c.args[6]:#x} from a pipe"
    if c.choice == PIPE_CLOSED:
        return c.assume(PIPE_BROKEN, target=name, detail=detail, action=c.choice)
    if c.choice:
        data = SYNTHETIC_FILE[: c.args[6]]
        c.write(c.args[5], data)
        c.io_status(c.args[4], SUCCESS, len(data))
        return c.assume(SUCCESS, target=name, detail=f"{detail} got={len(data):#x} (made up)", action=c.choice)
    return Answer(PENDING, ASSUMED, name, detail, "thread waits for data to read")


def read_file(c: Call) -> Answer:
    if _waits_for_pipe(c):
        return _read_pipe(c)
    handle, _, _, _, p_status, buffer, length, p_offset = c.args[:8]
    known = c.world.handles.get(handle)
    content = c.world.files.get(key(known.name), b"") if known else b""
    offset = c.u64(p_offset) if p_offset else known.position if known else 0
    data = content[offset : offset + length] if offset < 1 << 62 else b""
    status = SUCCESS if data else END_OF_FILE
    c.write(buffer, data)
    if known:
        known.position = offset + len(data)
    c.io_status(p_status, status, len(data))
    detail = f"length={length:#x} got={len(data):#x}"
    reply = c.assume(status, target=c.handle(handle), detail=detail, position=offset)
    if data and content == SYNTHETIC_FILE:
        reply.basis = FORCED  # placeholder bytes of a file that exploration made up
    return reply


def write_file(c: Call) -> Answer:
    handle, _, _, _, p_status, buffer, length = c.args[:7]
    data = c.read(buffer, min(length, MAX_DATA)) or b""
    known = c.world.handles.get(handle)
    if known and known.kind == "file":
        name = key(known.name)
        c.world.files[name] = (c.world.files.get(name, b"") + data)[: MAX_DATA]
    c.io_status(p_status, SUCCESS, length)
    return c.assume(
        SUCCESS, target=c.handle(handle), detail=f"length={length:#x}", data=data, data_kind="file"
    )


def _wrong(c: Call, least: int, detail: str) -> Optional[Answer]:
    """The answer if nothing can be told about a file because of the arguments."""
    handle, p_status, buffer, length = c.args[:4]
    status = INFO_LENGTH_MISMATCH if length < least else 0 if mapped(c, p_status, 16) else ACCESS_VIOLATION
    status = status or (DATATYPE_MISALIGNMENT if buffer & 3 else 0 if mapped(c, buffer, length) else ACCESS_VIOLATION)
    status = status or (TYPE_MISMATCH if handle == SELF_PROCESS else 0)
    if status:
        return Answer(status, IMAGE, c.handle(handle), detail)
    known = c.world.handles.get(handle)
    return None if known and known.kind == "socket" else bad_handle(c, handle, 0, "file")


# source: for class 48, ntoskrnl.exe (length and access), ntfs.sys (NtfsQueryNameInfo) and cdfs.sys of 26100
def _file_name(c: Call) -> Answer:
    """The name without the drive or the device.  The full one has no short names in it, which only the disk could tell."""
    handle, p_status, buffer, length, kind = c.args[:5]
    detail = "full name" if kind == FULL_NAME else "name"
    wrong, (volume, name) = _wrong(c, 8, detail), _place(c, handle)
    if wrong:
        return wrong
    if not volume or not volume.system or not name or kind == FULL_NAME and SHORTENED.search(name):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(handle), detail)
    name = name.rstrip("\\") or "\\"
    if kind == FULL_NAME and (volume.system == CDFS or name == "\\"):  # the caller has to find out in another way
        return Answer(INVALID_PARAMETER, IMAGE if volume.system == CDFS else ASSUMED, c.handle(handle), detail)
    text = name.encode("utf-16-le", "surrogatepass")
    part = text[: length - 4 & ~1]
    status = SUCCESS if part == text else BUFFER_OVERFLOW
    c.write(buffer, struct.pack("<I", len(text)) + part)
    c.io_status(p_status, status, 4 + len(part))
    basis = ASSUMED if handle in c.world.handles or kind == FULL_NAME else IMAGE
    return Answer(status, basis, c.handle(handle), f"{detail}: {name}")


# source: ntoskrnl.exe 19041 and 26100 (NtQueryVolumeInformationFile), and ntfs.sys of both for class 5
def query_volume(c: Call) -> Answer:
    handle, p_status, buffer, length, kind = c.args[:5]
    if kind not in (DEVICE, SYSTEM):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(handle), f"class={kind}")
    detail, least = ("device", 8) if kind == DEVICE else ("file system", 16)
    wrong, (volume, name) = _wrong(c, least, detail), _place(c, handle)
    if wrong:
        return wrong
    # The kernel sends some questions about a volume that is itself open to its driver, not to the file system
    if not volume or (volume.kind == NETWORK if kind == DEVICE else volume.system != NTFS or not name):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(handle), detail)
    status, basis = SUCCESS, ASSUMED if handle in c.world.handles else IMAGE
    if kind == DEVICE:
        data = struct.pack("<II", volume.kind, volume.traits)
        detail += f": type={volume.kind:#x} characteristics={volume.traits:#x}"
    else:
        text = "NTFS".encode("utf-16-le")[: length - 12]
        status, basis = SUCCESS if len(text) == 8 else BUFFER_OVERFLOW, ASSUMED
        data = struct.pack("<III", NTFS_TRAITS, 255, len(text)) + text
        detail += f": NTFS, flags={NTFS_TRAITS:#x} (others depend on the volume)"
    c.write(buffer, data)
    c.io_status(p_status, status, len(data))
    return Answer(status, basis, c.handle(handle), detail)


def query_file(c: Call) -> Answer:
    handle, p_status, buffer, length, kind = c.args[:5]
    if kind in (FILE_NAME, FULL_NAME):
        return _file_name(c)
    known = c.world.handles.get(handle)
    if kind != 5 or not known or length < 24:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(handle), f"class={kind}")
    size = len(c.world.files.get(key(known.name), b""))
    c.write(buffer, struct.pack("<QQIBBH", (size + 0xFFF) & ~0xFFF, size, 1, 0, _is_drive(c, known.name), 0))
    c.io_status(p_status, SUCCESS, 24)
    return c.assume(SUCCESS, target=known.name, detail=f"size={size:#x}")


def set_file(c: Call) -> Answer:
    handle, p_status, _, _, kind = c.args[:5]
    c.io_status(p_status, SUCCESS)
    names = {4: "times/attributes", 10: "rename", 13: "delete", 14: "position", 20: "end of file", 64: "delete", 65: "rename"}
    return c.assume(SUCCESS, target=c.handle(handle), detail=names.get(kind, f"class={kind}"))


def delete_file(c: Call) -> Answer:
    name = c.object_name(c.args[0])
    known = c.world.files.pop(key(name), None)
    return c.assume(NOT_FOUND if known is None else SUCCESS, target=name)


def list_folder(c: Call) -> Answer:
    """No file is known, so every folder looks as if its last file had been listed already."""
    found = _to_list(c)
    path = f"{found[0]}\\{key(found[2])}" if found else ""
    if found and c.choice:
        c.world.listed.add(found[:2])
        c.world.files[path] = SYNTHETIC_FILE
    if found and found[:2] in c.world.listed and path in c.world.files:  # the trace has not deleted it
        name, size = found[2], len(c.world.files[path])
        text = name.encode("utf-16-le", "surrogatepass")
        c.world.handles[c.args[0]].position = 1
        entry = struct.pack("<II32sQQII", 0, 0, bytes(32), size, (size + 0xFFF) & ~0xFFF, 0x80, len(text))
        if c.args[7] == 12:
            entry = struct.pack("<III", 0, 0, len(text))
        entry = entry.ljust(ENTRIES[c.args[7]], b"\0") + text
        c.write(c.args[5], entry)
        c.io_status(c.args[4], SUCCESS, len(entry))
        return Answer(SUCCESS, FORCED, c.handle(c.args[0]), f"file: {name}")
    c.io_status(c.args[4], NO_MORE_FILES)
    return c.assume(NO_MORE_FILES, target=c.handle(c.args[0]))


def _to_list(c: Call) -> Optional[Tuple[str, str, str]]:
    """The folder that the call lists, what it looks for there, and the name of a file that it would find.

    None if the trace did not open the folder, if it has got its file already, or if there is no room for one."""
    known, buffer, length, start = c.world.handles.get(c.args[0]), c.args[5], c.args[6], ENTRIES.get(c.args[7])
    again = c.args[8] & 1 if c.name == "NtQueryDirectoryFileEx" else c.args[10] & 0xFF
    if not known or known.kind != "file" or known.position and not again or not start:
        return None
    pattern = c.unicode(c.args[9]) if c.args[9] else ""
    name = "made-up.exe" if pattern in ("", "*", "*.*", "<") else pattern.translate(WILDCARDS)
    if len(name) > 255 or length < start + 2 * len(name) or not mapped(c, buffer, length):
        return None
    return key(known.name).rstrip("\\"), key(pattern), name


def _address(data: Optional[bytes]) -> str:
    """Printable IPv4 or IPv6 socket address."""
    if not data or len(data) < 8:
        return "?"
    family, port = struct.unpack_from("<H", data)[0], struct.unpack_from(">H", data, 2)[0]
    if family == 2:
        return ".".join(map(str, data[4:8])) + f":{port}"
    if family == 23 and len(data) >= 24:
        return "[" + ":".join(data[i : i + 2].hex() for i in range(8, 24, 2)) + f"]:{port}"
    return f"family {family}"


def _pointer_size(c: Call) -> int:
    """Size of a pointer in the input of a socket request, which WoW64 passes on as it is.

    The driver goes by the process, not by the code that makes the call.  So 64-bit code that a 32-bit
    program jumped to has to use the 32-bit layout as well.
    """
    return 4 if c.engine.source.wow64 else 8


# source: afd.sys 26100 (AfdFastIoDeviceControl), which reads what the 32-bit mswsock.dll 26100 writes
def _buffers(c: Call) -> List[Tuple[int, int]]:
    """(address, length) of each buffer that a send or a receive names."""
    size, p_in = _pointer_size(c), c.args[6]
    pointer = c.u32 if size == 4 else c.u64
    first, count = pointer(p_in), min(c.u32(p_in + size), 64)
    entries = [first + 2 * size * i for i in range(count)]
    return [(pointer(entry + size), c.u32(entry)) for entry in entries]


# source: mountmgr.sys 26100 (MountMgrQueryDosVolumePath)
def _letter_of_volume(c: Call, name: str) -> Answer:
    """The drive that a device is.  GetFinalPathNameByHandle asks for it."""
    p_in, in_length, p_out, room = c.args[6:10]
    size = c.u32(p_in) & 0xFFFF
    if in_length < 4 or size & 1 or in_length < size + 2 or room < 4:
        return Answer(INVALID_PARAMETER, IMAGE, name, "drive letter of a volume")
    device = (c.read(p_in + 2, size) or b"").decode("utf-16-le", "replace")
    there = (c.engine.source.drives() or (0,))[0]
    volumes = {letter: _volume(c, letter) for i, letter in enumerate(ascii_uppercase) if there >> i & 1}
    letters = [letter for letter, volume in volumes.items() if device and volume and volume.name.lower() == device.lower()]
    if len(letters) != 1:  # the device may be none, or the volume has a folder instead of a letter, or DefineDosDevice made one
        return Answer(NOT_IMPLEMENTED, UNMODELLED, name, f"drive letter of {device}")
    data = struct.pack("<I", 8) + f"{letters[0]}:\0\0".encode("utf-16-le")  # a list of names, and its size before it
    status, data = (SUCCESS, data) if room >= len(data) else (BUFFER_OVERFLOW, data[:4])
    c.write(p_out, data)
    c.io_status(c.args[4], status, len(data))
    return Answer(status, IMAGE, name, f"drive letter of {device}: {letters[0]}:")


# source: see _buffers
def device_control(c: Call) -> Answer:
    handle, _, _, _, p_status, code, p_in, in_length = c.args[:8]
    known = c.world.handles.get(handle)
    if code == LETTER_OF_VOLUME:
        there = known or (c.engine.source.opened(handle & ~3) if handle < SYNTHETIC_HANDLE else None)
        if there and _is_mount_manager(c, there.name or ""):
            return _letter_of_volume(c, c.handle(handle))
    if code in (NEXT_CONNECTION, QUERY_HANDLES) and not (known and known.kind != "socket"):
        return (_next_connection if code == NEXT_CONNECTION else _query_handles)(c, known.name if known else c.handle(handle))
    operation = AFD.get(code)
    if code == AVAILABLE and c.engine.process.reply is not None and c.args[9] >= 8:
        operation = "available"
    if not operation or (known and known.kind != "socket"):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(handle), f"code={code:#x}")
    name = known.name if known else c.handle(handle)
    if operation == "available":
        return _available(c, handle, name)
    if operation == "connect":
        start = 3 * _pointer_size(c)  # behind a flag and two handles
        peer = _address(c.read(p_in + start, min(28, max(in_length - start, 0))))
        if known and c.choice:
            known.name = peer
        status = SUCCESS if c.choice else CONNECTION_REFUSED
        c.io_status(p_status, status)
        return c.assume(status, target=peer, detail="connect", action=operation)
    if operation in ("send", "recv"):
        views = _buffers(c)
        if operation == "send":
            data = b"".join(c.read(a, min(n, MAX_DATA)) or b"" for a, n in views)
            c.io_status(p_status, SUCCESS, len(data))
            return c.assume(SUCCESS, target=name, detail=f"send length={len(data):#x}", data=data, data_kind="network", action=operation)
        if c.engine.process.reply is not None:
            return _receive(c, handle, name, views)
        total = 0
        if c.choice and views:
            total = min(views[0][1], len(SYNTHETIC_FILE))
            c.write(views[0][0], SYNTHETIC_FILE[:total])
        c.io_status(p_status, SUCCESS, total)
        return c.assume(SUCCESS, target=name, detail=f"recv got={total:#x}", action=operation)
    c.io_status(p_status, SUCCESS)
    return c.assume(SUCCESS, target=name, detail=operation, action=operation)


# source: afd.sys 26100 (AfdIrpCallDispatch, entry 3)
def _next_connection(c: Call, name: str) -> Answer:
    """What accept() waits for.  Nobody connects to a program in an image, unless a branch says so."""
    p_status, p_out, room = c.args[4], c.args[8], c.args[9]
    if room < 12:
        return Answer(INVALID_PARAMETER, IMAGE, name, f"room for a connection={room:#x}")
    if c.choice != CLIENT_CONNECTS:
        return Answer(PENDING, ASSUMED, name, "wait for a connection", "thread waits for a connection")
    data, peer = client(room)
    c.write(p_out, data)
    c.io_status(p_status, SUCCESS, len(data))
    return c.assume(SUCCESS, target=name, detail=f"a connection from {peer} (made up)")


# source: afd.sys 26100 and 19041 (function 13 of the table for quick calls: these checks, and -1 twice for the sockets of
# drivers of the current kind, TCP and UDP among them)
def _query_handles(c: Call, name: str) -> Answer:
    """mswsock.dll asks for handles to an address and a connection, which only transports of the old kind (TDI) have."""
    p_status, p_in, in_length, p_out, room = c.args[4], *c.args[6:10]
    size = 2 * _pointer_size(c)
    if in_length < 4 or room < size:
        return Answer(BUFFER_TOO_SMALL, IMAGE, name, "query handles")
    wanted = c.u32(p_in)
    if not wanted or wanted & ~3:
        return Answer(INVALID_PARAMETER, IMAGE, name, f"query handles={wanted:#x}")
    c.write(p_out, b"\xff" * size)
    c.io_status(p_status, SUCCESS, size)
    return c.assume(SUCCESS, target=name, detail=f"query handles={wanted:#x}: none")


def _receive(c: Call, handle: int, name: str, views: List[Tuple[int, int]]) -> Answer:
    """Next part of the supplied reply.  After its end the peer has closed the connection."""
    start = position = c.world.received.get(handle, 0)
    for address, length in views:
        data = c.engine.process.reply[position : position + length]
        c.write(address, data)
        position += len(data)
    peek = c.u32(c.args[6] + _pointer_size(c) + 8) & TDI_RECEIVE_PEEK
    if not peek:
        c.world.received[handle] = position
    total = position - start
    c.io_status(c.args[4], SUCCESS, total)
    detail = f"{'peek' if peek else 'recv'} got={total:#x} at {start:#x}"
    return Answer(SUCCESS, SUPPLIED, name, detail, action="recv", position=start)


# source: afd.sys 26100 and 19041 (AfdQueryReceiveInformation)
def _available(c: Call, handle: int, name: str) -> Answer:
    """How much of the supplied reply is left.  Code that waits for data asks this before it receives."""
    start = c.world.received.get(handle, 0)
    left = len(c.engine.process.reply) - start
    c.put64(c.args[8], left)  # two 32-bit counts: ordinary data, and urgent data, which a reply does not have
    c.io_status(c.args[4], SUCCESS, 8)
    return Answer(SUCCESS, SUPPLIED, name, f"available={left:#x} at {start:#x}", action="available")


HANDLERS = {
    "NtOpenFile": open_file, "NtCreateFile": open_file, "NtReadFile": read_file,
    "NtWriteFile": write_file, "NtQueryInformationFile": query_file, "NtSetInformationFile": set_file,
    "NtQueryAttributesFile": file_attributes, "NtQueryFullAttributesFile": file_attributes,
    "NtDeleteFile": delete_file, "NtDeviceIoControlFile": device_control,
    "NtFlushBuffersFile": acknowledge, "NtQueryDirectoryFile": list_folder,
    "NtQueryDirectoryFileEx": list_folder, "NtQueryVolumeInformationFile": query_volume,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtOpenFile": (1, 4, 5), "NtCreateFile": (1, 5, 6, 7, 8, 10), "NtReadFile": (6,),
    "NtWriteFile": (6,), "NtQueryInformationFile": (3, 4), "NtSetInformationFile": (3, 4),
    "NtDeviceIoControlFile": (5, 7, 9), "NtQueryVolumeInformationFile": (3, 4),
    "NtQueryDirectoryFile": (6, 7), "NtQueryDirectoryFileEx": (6, 7, 8),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    name, args = c.name, c.args
    if name in ("NtOpenFile", "NtCreateFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile"):
        refused = _refused(c) if name in ("NtOpenFile", "NtCreateFile") else None
        missing = c.object_name(args[2]) if refused else _file_missing(c)
        if refused and refused[2] == "disc is writable":
            return refused[2:]
        # A DLL that suddenly exists cannot be mapped, so that question leads nowhere
        return (refused[2] if refused else "file exists",) if missing and not missing.lower().endswith(".dll") else ()
    if name in ("NtQueryDirectoryFile", "NtQueryDirectoryFileEx"):
        found = _to_list(c)
        return (FILE_LISTED,) if found and found[:2] not in c.world.listed else ()
    if name == "NtReadFile":
        return (PIPE_WRITTEN, PIPE_CLOSED) if _waits_for_pipe(c) else ()
    if name == "NtDeviceIoControlFile":
        if args[5] == NEXT_CONNECTION:
            return (CLIENT_CONNECTS,) if client(args[9])[0] else ()
        if c.engine.process.reply is not None:  # the answer to recv is known then
            return ("host accepts",) if AFD.get(args[5]) == "connect" else ()
        return {"connect": ("host accepts",), "recv": ("host answers",)}.get(AFD.get(args[5], ""), ())
    return ()
