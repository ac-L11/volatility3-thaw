"""Build a raw x64 physical memory image that Volatility accepts as Windows.

Every kernel structure is laid out with a real, public symbol table (ISF) of a Windows 10
kernel.  The contents are synthetic: this tests the plugin, it is no replacement for an
image of a real machine.
"""
import json
import lzma
import struct
from pathlib import Path

from fakewin import INJECTED, PEB, TEB, TIME, make_pe
from thawcore.source import PAGE

KERNEL = 0xFFFFF80010000000
KERNEL_SIZE = 0x1046000
POOL = 0xFFFFA00000000000
KUSER = 0xFFFFF78000000000
FRAMES = 0xFFFFFA8000000000  # where MmPfnDatabase leads to
PROTECT_VALUES = [1, 2, 0x10, 0x20, 4, 8, 0x40, 0x80] + [0] * 24
PROTECT_INDEX = {"PAGE_READONLY": 1, "PAGE_EXECUTE_READ": 3, "PAGE_READWRITE": 4, "PAGE_EXECUTE_READWRITE": 6, "PAGE_EXECUTE_WRITECOPY": 7}
PTE_MASK = 1 << 45  # MiState.Hardware.InvalidPteMask: the bit inverted in entries that are not valid


def invalid(entry: int) -> int:
    """How Windows stores a page table entry that is not valid (L1TF mitigation)."""
    return entry | 0x10 if entry & PTE_MASK else entry ^ PTE_MASK


class Image:
    def __init__(self, isf: Path):
        self.isf = json.load(lzma.open(isf))
        self.types = self.isf["user_types"]
        self.physical = bytearray(0x1AD000)  # low memory is unused, the kernel DTB comes next
        self.kernel_dtb = self.frame()
        self.write(self.kernel_dtb + 0x1ED * 8, struct.pack("<Q", self.kernel_dtb | 0x63))
        for index in range(0x100, 0x200):  # kernel half, shared by every process
            if index != 0x1ED:
                self.write(self.kernel_dtb + index * 8, struct.pack("<Q", self.frame() | 0x63))
        self.pool = POOL

    def frame(self, data: bytes = b"") -> int:
        self.physical += data.ljust(PAGE, b"\0")
        return len(self.physical) - PAGE

    def write(self, physical: int, data: bytes) -> None:
        self.physical[physical : physical + len(data)] = data

    def _entry(self, dtb: int, address: int, create=True) -> int:
        """Physical address of the PTE."""
        table = dtb
        for shift in (39, 30, 21):
            slot = table + (address >> shift & 511) * 8
            entry = struct.unpack_from("<Q", self.physical, slot)[0]
            if not entry & 1:
                entry = self.frame() | 0x67
                self.write(slot, struct.pack("<Q", entry))
            table = entry & 0xFFFFFFFFFF000
        return table + (address >> 12 & 511) * 8

    def map(self, address: int, data: bytes, dtb=None, flags=0x67) -> None:
        for offset in range(0, max(len(data), 1), PAGE):
            page = self.frame(data[offset : offset + PAGE])
            self.write(self._entry(dtb or self.kernel_dtb, address + offset), struct.pack("<Q", page | flags))

    def set_pte(self, address: int, value: int, dtb: int) -> None:
        self.write(self._entry(dtb, address), struct.pack("<Q", value))

    def poke(self, address: int, data: bytes, dtb=None) -> None:
        for index, byte in enumerate(data):
            here = address + index
            entry = struct.unpack_from("<Q", self.physical, self._entry(dtb or self.kernel_dtb, here))[0]
            assert entry & 1, hex(here)
            self.physical[(entry & 0xFFFFFFFFFF000) + (here & 0xFFF)] = byte

    def peek(self, address: int) -> int:
        entry = struct.unpack_from("<Q", self.physical, self._entry(self.kernel_dtb, address))[0]
        return struct.unpack_from("<Q", self.physical, (entry & 0xFFFFFFFFFF000) + (address & 0xFFF))[0]

    def alloc(self, size: int, tag: bytes = b"Thaw") -> int:
        """Nonpaged pool, one allocation per page so that nothing overlaps."""
        address = self.pool
        self.pool += (size + 0x10 + 0xFFF) // PAGE * PAGE
        self.map(address, bytes(size + 0x10))
        self.poke(address + 4, tag)
        return address + 0x10

    def own(self, frame: int, entry: int, reading=False) -> None:
        """What the kernel keeps about a page of memory: which page table entry it belongs to, and whether it is being read from the disk."""
        size = self.types["_MMPFN"]["size"]
        place = FRAMES + (frame >> 12) * size
        for page in {place & ~0xFFF, place + size - 1 & ~0xFFF}:
            if not struct.unpack_from("<Q", self.physical, self._entry(self.kernel_dtb, page))[0]:
                self.map(page, bytes(PAGE))
        self.set("_MMPFN", place, PteAddress=entry, u3__e1=bytes([reading << self.field("_MMPFN", "u3.e1.ReadInProgress")[1]["bit_position"]]))

    def field(self, structure: str, path: str):
        offset, kind = 0, {"kind": "struct", "name": structure}
        for name in path.split("."):
            entry = self.types[kind["name"]]["fields"][name]
            offset, kind = offset + entry["offset"], entry["type"]
        return offset, kind

    def set(self, structure: str, base: int, **values) -> None:
        for path, value in values.items():
            offset, kind = self.field(structure, path.replace("__", "."))
            if isinstance(value, bytes):
                self.poke(base + offset, value)
            elif kind["kind"] == "bitfield":
                raise ValueError("write bitfields as a whole")
            else:
                name = kind.get("name", "")
                size = 8 if kind["kind"] == "pointer" else self.isf["base_types"].get(name, {}).get("size", 8)
                self.poke(base + offset, (value & (1 << 8 * size) - 1).to_bytes(size, "little"))

    def symbol(self, name: str) -> int:
        return KERNEL + self.isf["symbols"][name]["address"]

    def link(self, heads) -> None:
        """Join LIST_ENTRY structures into one circular list."""
        for index, head in enumerate(heads):
            self.poke(head, struct.pack("<QQ", heads[(index + 1) % len(heads)], heads[index - 1]))

    def unicode(self, text: str) -> bytes:
        data = text.encode("utf-16-le")
        buffer = self.alloc(len(data) + 2)
        self.poke(buffer, data)
        return struct.pack("<HHIQ", len(data), len(data) + 2, 0, buffer)


def kernel_unwind_data(service: int, wait: int) -> tuple:
    """(.pdata, unwind info) for two functions: an Nt* service that saves r12-r15 and
    xmm6, and the wait below it that overwrites them and saves what the dispatcher keeps
    in rbx and rbp."""
    # push r12, r13, r14, r15; sub rsp, 0x48; movaps [rsp+0x20], xmm6
    codes = [(0x20, 8, 6), 2, (0x10, 2, 8), (8, 0, 15), (6, 0, 14), (4, 0, 13), (2, 0, 12)]
    pack = lambda c: struct.pack("<BB", c[0], c[1] | c[2] << 4) if isinstance(c, tuple) else struct.pack("<H", c)  # noqa: E731
    first = struct.pack("<4B", 1, 0x20, len(codes), 0) + b"".join(map(pack, codes)) + b"\0\0"
    # push rbx, rbp, r12; sub rsp, 0x28
    codes = [(9, 2, 4), (5, 0, 12), (3, 0, 5), (2, 0, 3)]
    second = struct.pack("<4B", 1, 9, len(codes), 0) + b"".join(map(pack, codes))
    return first, second


def set_thread(image: Image, thread: int, pid=0, tid=0, teb=0, ended=None, cpus=(0, 0), io=False, flags=0, **fields) -> None:
    """What the kernel knows about a thread.  ``cpus``: a processor group and its mask, ``io``: a request is pending,
    ``flags``: _ETHREAD.CrossThreadFlags, others are members of _KTHREAD."""
    group, mask = cpus
    if "UserAffinityPrimaryGroup" in image.types["_KTHREAD"]["fields"]:  # Windows 11
        affinity = image.alloc(image.types["_KAFFINITY_EX"]["size"])
        image.set("_KAFFINITY_EX", affinity, Count=2, Size=32)
        image.poke(affinity + image.field("_KAFFINITY_EX", "Bitmap")[0] + 8 * group, struct.pack("<Q", mask))
        fields.update(UserAffinity=affinity, UserAffinityPrimaryGroup=group)
    else:
        fields.update(UserAffinity__Mask=mask, UserAffinity__Group=group)
    image.set("_KTHREAD", thread, Teb=teb, Header__SignalState=int(ended is not None), **fields)
    image.set("_ETHREAD", thread, Cid=struct.pack("<QQ", pid, tid), ExitStatus=ended or 0, CrossThreadFlags=flags)
    if not io:
        image.link([thread + image.field("_ETHREAD", "IrpList")[0]])


def queue_functions(image: Image, thread: int, functions=(), attached=False, wrong=(None, {})) -> None:
    """User APCs in the queue of a thread.  ``functions``: each with its three arguments.  ``attached``: the thread works
    in the memory of another process, and so has another queue there.  ``wrong``: (index, fields of that _KAPC), where
    "itself" is the address of the entry."""
    link, places = image.field("_KAPC", "ApcListEntry")[0], []
    for function, *arguments in (*functions, (0xDEC0DE, 0, 0, 0)):  # the last one is in the queue that does not count
        places.append(image.alloc(image.types["_KAPC"]["size"]))
        named = dict(zip(("NormalContext", "SystemArgument1", "SystemArgument2"), arguments))
        image.set("_KAPC", places[-1], Type=0x12, ApcMode=1, Inserted=1, Thread=thread, NormalRoutine=function, **named)
    queues = [thread + image.field("_KTHREAD", f"{name}.ApcListHead")[0] for name in ("ApcState", "SavedApcState")]
    for head, members in ((queues[attached], places[:-1]), (queues[not attached], places[-1:])):
        image.link([head])  # those of the kernel
        image.link([head + 16, *[place + link for place in members]])
    image.set("_KTHREAD", thread, ApcStateIndex=int(attached))
    index, fields = wrong
    if fields:
        image.set("_KAPC", places[index], **{name: places[index] + link if value == "itself" else value for name, value in fields.items()})


def wait_for_requests(image: Image, thread: int, objects=1, every=False, requests=(), other=False) -> list:
    """The thread waits for ``objects``, for ``every`` one or for any.  Returns a new thread if it is the ``other`` one
    that made the ``requests``.  They are fields of _IO_STACK_LOCATION (or of its DeviceIoControl), and "index": the
    object that the thread waits for, "event": which one it is, that of the "caller", that of the "file" or "both" if there is
    one of the caller too, "waits": whether the file is synchronous, "driver", "status", "buffer", "irp": fields of the _IRP, "direct": address and
    size of the memory that the driver writes to itself, "next": where the list goes on after it, "itself" or an address."""
    size = lambda name: image.types[name]["size"]  # noqa: E731
    blocks, events = image.alloc(size("_KWAIT_BLOCK") * objects), [image.alloc(size("_KEVENT")) for _ in range(objects)]
    owner = image.alloc(size("_ETHREAD"), b"Thre") if other else thread
    link, entries, damaged = image.field("_IRP", "ThreadListEntry")[0], [], {}
    for wanted in requests:
        about = {"index": 0, "event": "caller", "waits": False, "driver": "\\Driver\\AFD", "status": 0, "buffer": 0, "irp": {}, "direct": (), "next": None, **wanted}
        index, event, waits, driver, status, buffer, more, direct, goes_on = (
            about.pop(name) for name in ("index", "event", "waits", "driver", "status", "buffer", "irp", "direct", "next"))  # fmt: skip
        irp, file, place = (image.alloc(size(name)) for name in ("_IRP", "_FILE_OBJECT", "_IO_STACK_LOCATION"))
        device, owned = image.alloc(size("_DEVICE_OBJECT")), image.alloc(size("_DRIVER_OBJECT"))
        image.set("_DRIVER_OBJECT", owned, DriverName=image.unicode(driver))
        image.set("_DEVICE_OBJECT", device, DriverObject=owned)
        image.set("_FILE_OBJECT", file, Type=5, DeviceObject=device, Flags=0x40000 | 2 * waits)
        fields = {name if name.startswith("M") else f"Parameters__DeviceIoControl__{name}": value for name, value in about.items()}
        image.set("_IO_STACK_LOCATION", place, **fields)
        if direct:
            list_ = image.alloc(size("_MDL"))
            image.set("_MDL", list_, StartVa=direct[0] & ~0xFFF, ByteOffset=direct[0] & 0xFFF, ByteCount=direct[1])
            more = {**more, "MdlAddress": list_}
        known = {"Type": 6, "UserEvent": 0 if event == "file" else events[index], "UserIosb": status, "UserBuffer": buffer}
        known.update(Tail__Overlay__CurrentStackLocation=place, Tail__Overlay__OriginalFileObject=file)
        image.set("_IRP", irp, **{**known, **more})
        if event != "caller":
            events[index] = file + image.field("_FILE_OBJECT", "Event")[0]
        entries.append(irp + link)
        if goes_on is not None:
            damaged[irp + link] = irp + link if goes_on == "itself" else goes_on
    image.link([thread + image.field("_ETHREAD", "IrpList")[0]])
    image.link([owner + image.field("_ETHREAD", "IrpList")[0], *entries])
    for entry, following in damaged.items():
        image.poke(entry, struct.pack("<Q", following))
    for index, event in enumerate(events):
        image.set("_KWAIT_BLOCK", blocks + size("_KWAIT_BLOCK") * index, WaitType=int(not every), Object=event)
    image.set("_KTHREAD", thread, WaitBlockList=blocks, WaitBlockCount=objects)
    return [owner] if other else []


TYPES, COOKIE = ["Event", "Thread", "Process", "File", "Key", "Mutant", "Section", "Directory", "SymbolicLink", "Semaphore", "Device"], 0xA5


def set_type(image: Image, body: int, kind: str) -> None:
    header = body - image.field("_OBJECT_HEADER", "Body")[0]
    image.set("_OBJECT_HEADER", header, TypeIndex=TYPES.index(kind) + 2 ^ COOKIE ^ header >> 8 & 0xFF)


def named_object(image: Image, path: str, structure: str, made: dict) -> int:
    """Address of an object.  ``path``: its full name, "" for the first directory.  ``made``: name -> address of the
    directories that it is in, which are made too."""
    if path not in made:
        name, body = image.types["_OBJECT_HEADER_NAME_INFO"]["size"], image.field("_OBJECT_HEADER", "Body")[0]
        place = image.alloc(name + body + image.types[structure]["size"])
        folder, _, last = path.rpartition("\\")
        parent = named_object(image, folder, "_OBJECT_DIRECTORY", made) if path else 0
        image.set("_OBJECT_HEADER_NAME_INFO", place, Name=image.unicode(last or "\\"), Directory=parent)
        image.set("_OBJECT_HEADER", place + name, InfoMask=2)
        made[path] = place + name + body
        set_type(image, made[path], "Directory")
        if path:  # which of the lists it is in has no meaning here
            entry, bucket = image.alloc(image.types["_OBJECT_DIRECTORY_ENTRY"]["size"]), parent + 8 * (len(last) % 37)
            image.set("_OBJECT_DIRECTORY_ENTRY", entry, ChainLink=image.peek(bucket), Object=made[path])
            image.poke(bucket, struct.pack("<Q", entry))
        else:
            image.poke(image.symbol("ObpRootDirectoryObject"), struct.pack("<Q", made[path]))
    return made[path]


def make_device(image: Image, path: str, system: str, made: dict) -> int:
    """A disk, or a drive for discs if it is called so.  ``system``: driver of its file system, "" if none is mounted."""
    disc, known = "CdRom" in path, path in made
    place = named_object(image, path, "_DEVICE_OBJECT", made)
    if not known:
        set_type(image, place, "Device")
        image.set("_DEVICE_OBJECT", place, DeviceType=2 if disc else 7, Characteristics=0x101 if disc else 0x20000)
        block = image.alloc(image.types["_VPB"]["size"])
        image.set("_DEVICE_OBJECT", place, Vpb=block)
        if system:
            driver, volume = (image.alloc(image.types[kind]["size"]) for kind in ("_DRIVER_OBJECT", "_DEVICE_OBJECT"))
            image.set("_DRIVER_OBJECT", driver, DriverName=image.unicode(system))
            image.set("_DEVICE_OBJECT", volume, DriverObject=driver)
            image.set("_VPB", block, DeviceObject=volume, Flags=1)
    return place


def drive_letters(image: Image, process: int, own: dict, shared: dict) -> None:
    """Those that only this process has and those that all have, as letter -> kind of drive."""
    size = lambda name: image.types[name]["size"]  # noqa: E731
    mine, theirs = image.alloc(size("_DEVICE_MAP")), image.alloc(size("_DEVICE_MAP"))
    for place, letters in ((mine, own), (theirs, shared)):
        kinds = bytes(letters.get(chr(65 + i), 0) for i in range(32))
        image.set("_DEVICE_MAP", place, DriveMap=sum(1 << ord(letter) - 65 for letter in letters), DriveType=kinds)
    if "GlobalDeviceMap" in image.types["_DEVICE_MAP"]["fields"]:
        image.set("_DEVICE_MAP", mine, GlobalDeviceMap=theirs)
        mine |= 5  # this many references are left
    else:
        folder = image.alloc(size("_OBJECT_DIRECTORY"))
        image.set("_OBJECT_DIRECTORY", folder, DeviceMap=theirs)
        image.set("_DEVICE_MAP", mine, GlobalDosDevicesDirectory=folder)
    image.set("_EPROCESS", process, DeviceMap=struct.pack("<Q", mine if own is not shared else theirs))


def open_file(image: Image, file: int, device: str, name: str, system: str, made: dict) -> None:
    """``name``: of the file on this ``device``, ``system``: driver of its file system, "" if it has none."""
    place = make_device(image, device, system, made)
    image.set("_FILE_OBJECT", file, Type=5, DeviceObject=place, FileName=image.unicode(name))
    if system:
        driver, volume, block = (image.alloc(image.types[kind]["size"]) for kind in ("_DRIVER_OBJECT", "_DEVICE_OBJECT", "_VPB"))
        image.set("_DRIVER_OBJECT", driver, DriverName=image.unicode(system))
        image.set("_DEVICE_OBJECT", volume, DriverObject=driver)
        image.set("_VPB", block, DeviceObject=volume)
        image.set("_FILE_OBJECT", file, Vpb=block)


def open_key(image: Image, key: int, path: str, tags: int = 0x400) -> None:
    """A handle to a registry key.  ``path``: from "\\REGISTRY" on, whose own block has no parent.  A name in small letters is
    one with two bytes for each letter.  ``tags``: the number that programs keep with the handle."""
    parent = 0
    image.poke(key + image.field("_CM_KEY_BODY", "HandleTags")[0], struct.pack("<HH", 0x40, tags))  # two halves of one number
    for name in path.split("\\")[1:]:
        block, names = image.alloc(image.types["_CM_KEY_CONTROL_BLOCK"]["size"]), image.alloc(0x100)
        text = name.encode("utf-16-le" if name.islower() else "ascii")
        image.poke(names, struct.pack("<I", int(not name.islower())))  # Compressed
        image.set("_CM_NAME_CONTROL_BLOCK", names, NameLength=len(text), Name=text)
        image.set("_CM_KEY_CONTROL_BLOCK", block, ParentKcb=parent, NameBlock=names)
        parent = block
    image.set("_CM_KEY_BODY", key, KeyControlBlock=parent)


def handle_table(image: Image, opened: dict, level: int, processes: dict) -> int:
    """A _HANDLE_TABLE.  ``opened``: handle -> (type, access, arguments of set_thread and "process", its base priority).
    For a process the last one is its ID; ``processes`` says where they are.  For a file: see open_file, for a device: see
    make_device, for others a name,
    and for a link where it leads to too.  Without an access, there is such an object but no handle to it."""
    size = lambda name: image.types[name]["size"]  # noqa: E731
    pages, made = {}, {}
    image.poke(image.symbol("ObpInfoMaskToOffset"), bytes([0, 0x20, 0x20, 0x40]))
    image.poke(image.symbol("ObHeaderCookie"), bytes([COOKIE]))
    for index, name in enumerate(TYPES, 2):
        entry = image.alloc(size("_OBJECT_TYPE"))
        image.set("_OBJECT_TYPE", entry, Name=image.unicode(name))
        image.poke(image.symbol("ObTypeIndexTable") + 8 * index, struct.pack("<Q", entry))

    def page(depth: int, number: int) -> int:
        """Address of a page of the table, which is made along with those above it."""
        if (depth, number) not in pages:
            pages[depth, number] = image.alloc(PAGE)
            if depth < level:
                image.poke(page(depth + 1, number >> 9) + 8 * (number & 511), struct.pack("<Q", pages[depth, number]))
        return pages[depth, number]

    for value, (kind, access, about) in opened.items():
        before = image.field("_OBJECT_HEADER", "Body")[0]
        body = processes.get(about) if kind == "Process" else None
        path, goal = about if kind == "SymbolicLink" else (about, "")
        if kind in ("Event", "Mutant", "Section", "Semaphore", "Directory", "SymbolicLink") and about:
            body = named_object(image, path, "_OBJECT_DIRECTORY", made)  # the biggest of them
        if kind == "Device":
            body = make_device(image, *about, made)
        header = body - before if body else image.alloc(size("_OBJECT_HEADER") + size("_ETHREAD"))
        body = header + before
        set_type(image, body, kind)
        if goal:
            image.set("_OBJECT_SYMBOLIC_LINK", body, LinkTarget=image.unicode(goal))
        if kind == "Section" and about:
            image.set("_SECTION", body, SizeOfSection=0x3000)
            image.poke(body + image.field("_SECTION", "u")[0], struct.pack("<I", 0x20 if about.endswith(".dll") else 0))  # Image
        if kind == "Semaphore":
            image.set("_KSEMAPHORE", body, Header__SignalState=5, Limit=9)
        if access is None:
            continue
        if about and kind == "Thread":
            process = image.alloc(size("_EPROCESS"))
            image.set("_KPROCESS", process, BasePriority=about["process"])
            set_thread(image, body, Process=process, **{name: known for name, known in about.items() if name != "process"})
        if kind == "File":
            open_file(image, body, *about, made)
        if kind == "Key":
            open_key(image, body, about)
        shift = image.types["_HANDLE_TABLE_ENTRY"]["fields"]["ObjectPointerBits"]["type"]["bit_position"]
        entry = struct.pack("<QQ", (header >> 4 & (1 << 44) - 1) << shift | 1, access)
        for place in (value & 0x3FC, 0):  # the first entry of a page is not for a handle
            image.poke(page(0, value >> 10) + 4 * place, entry)
    table = image.alloc(size("_HANDLE_TABLE"))
    image.set("_HANDLE_TABLE", table, TableCode=page(level, 0) | level)
    return table


def build(isf: Path, processes, thread: dict, shared=(), owner=lambda entry: entry) -> bytes:
    """``processes``: list of (FakeProcess, name, missing pages).  The first one owns ``thread``,
    a dict with the user registers it had when it entered its system call, and its "state" if it
    does not wait.  "suspended" is "waiting" if that happened during the call, "new" if the thread never
    ran, "larger" if the kernel went on with another stack before; "kernel" replaces fields of its
    _KTHREAD.  The dict receives "cr3", which it has while it runs, and "cpu", what a CPU has in the middle of
    the system call.

    A missing page maps its address to the page table entry, or to "direct" for an entry
    that names the shared one, or to "transition" for its own page, which has left the working set.  ``shared`` maps addresses to pages that no process has and
    only the shared page table entries of the mapped file lead to.  ``owner``: address of such an entry -> address of
    the one that the kernel says this page belongs to, None if the image does not have what the kernel says.

    ``thread`` can also have what else is "known" about it, see set_thread, which handles are "opened"
    in its process, with the "level" of their table, see handle_table, what is in its "queue", see queue_functions, what
    it has to "wait" for, see wait_for_requests, and the "drives" of the process, see drive_letters.
    "reading": Windows was still reading all pages in transition from the disk."""
    image = Image(isf)
    guid = image.isf["metadata"]["windows"]["pdb"]["GUID"]
    names = [entry["address"] for entry in image.isf["symbols"].values()]

    # Kernel image: headers and unwind data, plus the pages of the few globals in use
    copy_end = image.symbol("KiSystemServiceCopyEnd") - KERNEL
    service, wait = 0x300000, 0x301000
    first, second = kernel_unwind_data(service, wait)
    info = 0x2000
    pdata = struct.pack("<6I", service, service + 0x200, info, wait, wait + 0x200, info + len(first))
    header = bytearray(make_pe("ntoskrnl.exe", bytes(0x1000) + first + second, {}, pdb=(guid, 1, b"ntkrnlmp.pdb"), pdata=pdata, size=KERNEL_SIZE))
    image.map(KERNEL, bytes(header))
    used = ["PsActiveProcessHead", "MmProtectToValue", "ObHeaderCookie", "ObTypeIndexTable", "ObpInfoMaskToOffset", "ObpRootDirectoryObject", "MmPfnDatabase"]
    mask = image.symbol("MiState") + image.field("_MI_SYSTEM_INFORMATION", "Hardware.InvalidPteMask")[0]
    pages = {image.symbol(n) + extra & ~0xFFF for n in used for extra in (0, 127)}
    for page in sorted(pages | {mask & ~0xFFF}):
        if page >= KERNEL + len(header):
            image.map(page, bytes(PAGE))
    image.poke(image.symbol("MmProtectToValue"), struct.pack("<32I", *PROTECT_VALUES))
    image.poke(mask, struct.pack("<Q", PTE_MASK))
    image.poke(image.symbol("MmPfnDatabase"), struct.pack("<Q", FRAMES))
    assert max(names) < KERNEL_SIZE

    links, thread_offset = [image.symbol("PsActiveProcessHead")], image.field("_ETHREAD", "ThreadListEntry")[0]
    before, size = image.field("_OBJECT_HEADER", "Body")[0], image.types["_EPROCESS"]["size"]
    objects = {source.pid: image.alloc(before + size, b"Proc") + before for source, _, _ in processes}
    for index, (source, name, missing) in enumerate(processes):
        dtb = image.frame()
        image.physical[dtb + 0x800 : dtb + 0x1000] = image.physical[image.kernel_dtb + 0x800 : image.kernel_dtb + 0x1000]
        for address, data in source.data.items():
            if address not in missing:
                region = source.region_at(address)
                code = address == INJECTED or region and "EXECUTE" in region.protection
                image.map(address, data, dtb, 0x67 if code else 0x67 | 1 << 63)
        tables: dict = {}
        vad_root = vads(image, source.regions, shared, tables, owner, thread.get("reading", False))
        for address, entry in missing.items():
            if entry == "direct":
                entry = invalid((tables[address] & (1 << 48) - 1) << 16 | 0x400)
            elif entry == "transition":
                frame = image.frame(source.data[address])
                image.own(frame, KERNEL, thread.get("reading", False))
                entry = invalid(frame | 0x860)
            image.set_pte(address, entry, dtb)
        # "copied": pages of files that the first process has written to.  All others are the shared ones
        for address, place in tables.items() if "copied" in thread and not index else ():
            entry = image.frame() | 0x67 if address in thread["copied"] else struct.unpack_from("<Q", image.physical, image._entry(dtb, address))[0]
            image.poke(place, struct.pack("<Q", entry))
        process = objects[source.pid]
        links.append(process + image.field("_EPROCESS", "ActiveProcessLinks")[0])
        image.set("_EPROCESS", process, UniqueProcessId=source.pid, InheritedFromUniqueProcessId=source.ppid,
                  ImageFileName=name.encode()[:14], Peb=PEB, ExitStatus=getattr(source, "status", 0x103), Pcb__DirectoryTableBase=dtb, CreateTime=struct.pack("<Q", TIME))  # fmt: skip
        head = process + image.field("_EPROCESS", "ThreadListHead")[0]
        image.set("_EPROCESS", process, VadRoot=struct.pack("<Q", vad_root), Protection=bytes([thread.get("protection", 0)]),
                  SectionBaseAddress=thread.get("program", 0))  # fmt: skip
        if index:
            image.link([head])
            ended = getattr(source, "ended", 0)
            image.set("_EPROCESS", process, ExitTime=struct.pack("<Q", ended), Pcb__Header__SignalState=int(ended > 0),
                      Pcb__BasePriority=source.processes[0].priority, Pcb__Affinity__Bitmap=source.affinity)  # fmt: skip
        else:
            ethread = make_thread(image, source, thread, service, wait, copy_end)
            image.set("_KTHREAD", ethread, Process=process)
            queue_functions(image, ethread, **thread.get("queue", {}))
            if source.wow64:
                image.set("_EPROCESS", process, WoW64Process=image.alloc(image.types["_EWOW64PROCESS"]["size"]))
            if "known" in thread:
                set_thread(image, ethread, source.pid, thread["tid"], TEB, **thread["known"])
            if "opened" in thread:
                image.set("_EPROCESS", process, ObjectTable=handle_table(image, thread["opened"], thread["level"], objects))
            if "drives" in thread:
                drive_letters(image, process, *thread["drives"])
            thread["cr3"] = dtb
            if "raised" in thread:
                raise_exception(image, process, **thread["raised"])
            image.link([head, ethread + thread_offset])
            if "wait" in thread:
                image.link([head, *[each + thread_offset for each in (ethread, *wait_for_requests(image, ethread, **thread["wait"]))]])
    image.link(links)
    # The first process maps KUSER_SHARED_DATA in user space, the kernel at its fixed address
    image.map(KUSER, processes[0][0].data[0x7FFE0000])
    # Volatility 3 2.29 does not find the kernel in an image that is smaller than 16 MB
    return bytes(image.physical).ljust(16 << 20, b"\0")


def vads(image: Image, regions, shared, tables: dict, owner=lambda entry: entry, reading=False) -> int:
    """A (degenerate) VAD tree; returns its root.  ``tables`` receives, for every page of
    a mapped file, the address of its shared page table entry."""
    right = 0
    for region in sorted(regions, key=lambda r: -r.start):
        node = image.alloc(image.types["_MMVAD"]["size"], b"VadS" if region.private else b"Vad ")
        first, last = region.start >> 12, (region.end >> 12) - 1
        fields = image.types["_MMVAD_FLAGS"]["fields"]
        flags = PROTECT_INDEX[region.protection] << fields["Protection"]["type"]["bit_position"]
        flags |= region.private << fields["PrivateMemory"]["type"]["bit_position"]
        if region.watch and "_MM_PRIVATE_VAD_FLAGS" in image.types:  # older kernels have no such flag
            flags |= 1 << image.types["_MM_PRIVATE_VAD_FLAGS"]["fields"]["WriteWatch"]["type"]["bit_position"]
        flags |= (2 if region.kind == 0x1000000 else 0) << fields["VadType"]["type"]["bit_position"]
        flags |= region.node << fields["PreferredNode"]["type"]["bit_position"]
        image.set("_MMVAD_SHORT", node, StartingVpn=first, StartingVpnHigh=first >> 32, EndingVpn=last, EndingVpnHigh=last >> 32,
                  u=struct.pack("<I", flags), VadNode__Right=right)  # fmt: skip
        if region.commit is not None:
            newer = "CommitCharge" in image.types["_MMVAD_SHORT"]["fields"]
            pages = region.commit >> 12 if newer else region.commit >> 12 | 1 << 31  # there the highest bit is something else
            image.set("_MMVAD_SHORT", node, **{"CommitCharge" if newer else "u1": struct.pack("<I", pages)})
        if region.kind == 0x8000000:
            subsection = image.alloc(image.types["_SUBSECTION"]["size"])
            image.set("_SUBSECTION", subsection, ControlArea=image.alloc(image.types["_CONTROL_AREA"]["size"]))
            image.set("_MMVAD", node, Subsection=subsection)
        if region.watch and "_MI_VAD_EVENT_BLOCK" in image.types:  # one bit for each page that was written and then left the working set
            marks, block = image.alloc(8), image.alloc(image.types["_MI_VAD_EVENT_BLOCK"]["size"])
            other = image.alloc(image.types["_MI_VAD_EVENT_BLOCK"]["size"])
            image.poke(marks, struct.pack("<Q", region.watch))
            image.set("_MI_VAD_EVENT_BLOCK", block, WaitReason=4, BitMap__Buffer=marks)
            image.set("_MI_VAD_EVENT_BLOCK", other, WaitReason=2, Next=block)
            if "EventList" in image.types["_MMVAD_SHORT"]["fields"]:
                image.set("_MMVAD_SHORT", node, EventList=other)
            else:  # Windows 11 has something else in the lowest bits
                image.set("_MMVAD_SHORT", node, u5__EventList=other | 5)
        if region.path:
            file = image.alloc(image.types["_FILE_OBJECT"]["size"], b"File")
            image.set("_FILE_OBJECT", file, Type=5, FileName=image.unicode(region.path), DeletePending=int(region.deleted))
            area = image.alloc(image.types["_CONTROL_AREA"]["size"])
            segment = image.alloc(image.types["_SEGMENT"]["size"])
            image.set("_SEGMENT", segment, BasedAddress=getattr(region, "based", region.start))
            image.set("_CONTROL_AREA", area, FilePointer=struct.pack("<Q", file | 7), Segment=segment)
            subsection = image.alloc(image.types["_SUBSECTION"]["size"])
            image.set("_SUBSECTION", subsection, ControlArea=area)
            pages = range(region.start, region.end, PAGE)
            table = image.alloc(8 * len(pages))
            image.set("_MMVAD", node, Subsection=subsection, FirstPrototypePte=table, LastContiguousPte=table + 8 * (len(pages) - 1))
            for index, address in enumerate(pages):
                tables[address] = table + 8 * index
                if address in shared:  # in transition: no longer in use, but still in memory
                    frame = image.frame(shared[address])
                    image.poke(tables[address], struct.pack("<Q", invalid(frame | 0x860)))
                    if owner(tables[address]) is not None:
                        image.own(frame, owner(tables[address]), reading)
        right = node
    return right


def raise_exception(image: Image, process: int, number: int, handled=False) -> None:
    """The system call ``number`` is NtRaiseException, and the program did not handle the exception."""
    table, field = image.symbol("KiServiceTable"), image.types["_EPROCESS"]["fields"]["Crashed"]
    image.map(table + 4 * number & ~0xFFF, bytes(PAGE))
    image.poke(table + 4 * number, struct.pack("<i", image.symbol("NtRaiseException") - table << 4 | 3))
    image.poke(process + field["offset"], bytes([(not handled) << field["type"]["bit_position"]]))


def make_thread(image: Image, source, regs: dict, service: int, wait: int, copy_end: int) -> int:
    thread = image.alloc(image.types["_ETHREAD"]["size"], b"Thre")
    stack = image.alloc(0x5000)
    top = stack + 0x4FF0 & ~0xF
    frame = top - image.types["_KTRAP_FRAME"]["size"]
    image.set("_KTRAP_FRAME", frame, Rip=regs["rip"], Rsp=regs["rsp"], Rbp=regs["rbp"], Rbx=regs["rbx"], Rsi=regs["rsi"],
              Rdi=regs["rdi"], SegCs=0x33, SegSs=0x2B, EFlags=regs["eflags"] & 0xFFFFFFFF, ExceptionActive=2)  # fmt: skip

    def push(value: int, rsp: int) -> int:
        image.poke(rsp - 8, struct.pack("<Q", value))
        return rsp - 8

    def call(back: int, saved: dict, rsp: int) -> int:
        """The service is called and waits."""
        rsp = push(KERNEL + back, rsp)
        for name in ("r12", "r13", "r14", "r15"):
            rsp = push(saved[name], rsp)
        rsp -= 0x48
        image.poke(rsp + 0x20, (saved["ymm6"] & (1 << 128) - 1).to_bytes(16, "little"))
        rsp = push(KERNEL + service + 0x80, rsp)
        rsp = push(saved["rbx"], rsp)
        rsp = push(saved["rbp"], rsp)
        rsp = push(0xBAD12, rsp)  # r12, clobbered by the service
        return rsp - 0x28

    size, suspended = image.types["_KTRAP_FRAME"]["size"], regs.get("suspended")
    trap, rsp = frame, frame - 0x70
    if suspended == "new":  # interrupted on the way to user mode
        image.set("_KTRAP_FRAME", frame, Rcx=regs["rcx"], Rdx=regs["rdx"])
        trap = rsp = rsp - size
        image.set("_KTRAP_FRAME", trap, Rip=KERNEL + service, Rsp=frame - 0x70, SegCs=0x10, SegSs=0x18)
    else:  # KiSystemServiceCopyEnd calls the service, with values of its own in rbx and rbp
        rsp = call(copy_end + 0x25, {**regs, "rbx": thread, "rbp": frame + 0x80}, rsp)
    if suspended:  # the thread waits once more, on top of what it was doing
        rsp = call(wait + 0x80, dict.fromkeys(("rbx", "rbp", "r12", "r13", "r14", "r15", "ymm6"), 0xBAD), rsp)
        image.set("_KTHREAD", thread, InitialStack=top)
    if suspended == "larger":  # another thread had this memory before, and what it left there is not cleared
        other = image.alloc(0x5000) + 0x4F00
        image.set("_KTRAP_FRAME", other - size, Rip=INJECTED, Rsp=regs["rsp"], SegCs=0x33)
        flag = image.types["_KSTACK_CONTROL"]["fields"]["StackExpansion"]["type"]["bit_position"]
        image.set("_KSTACK_CONTROL", other, ActualLimit=(other & ~0xFFF) | 1 << flag, Previous__InitialStack=top)
        image.set("_KTHREAD", thread, InitialStack=other)
    image.map(KERNEL + wait, bytes(PAGE))  # neither a pop nor a ret nor a jump
    regs["cpu"] = {"rip": KERNEL + wait + 0x80, "rsp": rsp}
    rsp = push(KERNEL + wait + 0x80, rsp)  # return address of the context switch
    kernel_stack = rsp - 0x30

    image.set("_ETHREAD", thread, Win32StartAddress=regs["start"], CreateTime=struct.pack("<Q", TIME),
              Cid=struct.pack("<QQ", source.pid, regs["tid"]))  # fmt: skip
    image.set("_KTHREAD", thread, TrapFrame=0 if suspended in ("waiting", "larger") else trap, KernelStack=kernel_stack, Teb=TEB, StackLimit=stack, StackBase=top,
              State=regs.get("state", 5), WaitReason=5 if suspended else 4)  # fmt: skip
    image.set("_KTHREAD", thread, **regs.get("kernel", {}))
    return thread


def core_dump(memory: bytes, notes) -> bytes:
    """The memory in an ELF file as VirtualBox writes it.  ``notes`` has the content of the note of each CPU."""
    pack = lambda name, kind, data: struct.pack("<III", len(name), len(data), kind) + name.ljust(8, b"\0") + data  # noqa: E731
    about = struct.pack("<6I", 0xC01AC0DE, 0x10006, 24, 0x702000C, 0x2A935, len(notes))
    data = pack(b"VBCORE", 0xB00, about) + b"".join(pack(b"VBCPU", 0xB01, note) for note in notes)
    start = 64 + 2 * 56
    header = b"\x7fELF\2\1".ljust(16, b"\0") + struct.pack("<HHIQQQI6H", 4, 62, 0, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    for kind, place, size in ((4, start, len(data)), (1, start + len(data), len(memory))):
        header += struct.pack("<IIQQQQQQ", kind, 4, place, 0, 0, size, size, 0)
    return header + data + memory
