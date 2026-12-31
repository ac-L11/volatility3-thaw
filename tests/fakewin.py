"""A small hand-made Windows process: ntdll, kernel32, a TEB, a stack and injected code."""
import struct
import subprocess
import tempfile
from pathlib import Path

import unicorn
from thawcore import kernel
from thawcore.engine import DOOR, SENTINEL, SHARED_DATA
from thawcore.source import ABSENT, PAGE, PRESENT, SWAPPED, ZERO, Module, Process, Region, Source

NTDLL, KERNEL32, INJECTED = 0x7FFA10000000, 0x7FFA08000000, 0x1F0000
TEB, STACK, STACK_SIZE, CONTEXT = 0x2FE000, 0x10000000, 0x100000, 0x400000
PEB = 0x2FD000
HEAP, TIMER_CODE, WATCHED = 0x500000, 0x600000, 0x700000
NTDLL_GUID = "7468617774686177746861777468617A"
TIMER_TABLE = 0x20  # where the function table of thread pool timers is said to be in this ntdll
TIME = 133_600_000_000_000_000  # a day in 2024


def asm(text: str) -> bytes:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / "a.asm").write_text("bits 64\ndefault rel\n" + text)
        subprocess.check_call(["nasm", "-fbin", "-o", path / "a.bin", path / "a.asm"])
        return (path / "a.bin").read_bytes()


def make_pe(name: str, code: bytes, exports: dict, pdb=None, pdata=b"", load_config=b"", size=0) -> bytes:
    """A mapped PE32+ image: headers, code at 0x1000, tables behind it."""
    tables = 0x1000 + (len(code) + 0xFFF & ~0xFFF)
    blob = bytearray()

    def add(data: bytes) -> int:
        while len(blob) % 16:
            blob.append(0)
        blob.extend(data)
        return tables + len(blob) - len(data)

    directories = [(0, 0)] * 16
    if exports:
        names = sorted(exports)
        start = add(bytes(40))
        functions = add(b"".join(struct.pack("<I", exports[n]) for n in names))
        ordinals = add(b"".join(struct.pack("<H", i) for i in range(len(names))))
        strings = [add(n.encode() + b"\0") for n in names]
        pointers = add(b"".join(struct.pack("<I", s) for s in strings))
        title = add(name.encode() + b"\0")
        struct.pack_into("<IIIIIIIIII", blob, start - tables, 0, 0, 0, title, 1, len(names), len(names), functions, pointers, ordinals)
        directories[0] = (start, tables + len(blob) - start)
    if pdata:
        directories[3] = (add(pdata), len(pdata))
    if load_config:
        directories[10] = (add(load_config), len(load_config))
    if pdb:
        guid, age, file = pdb
        fields = struct.pack("<IHH", int(guid[:8], 16), int(guid[8:12], 16), int(guid[12:16], 16)) + bytes.fromhex(guid[16:])
        record = add(b"RSDS" + fields + struct.pack("<I", age) + file + b"\0")
        length = 24 + len(file) + 1
        directories[6] = (add(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, length, record, record)), 28)
    total = size or tables + (len(blob) + 0xFFF & ~0xFFF)
    header = bytearray(0x1000)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    struct.pack_into("<4sHHIIIHH", header, 0x80, b"PE\0\0", 0x8664, 1, 0, 0, 0, 240, 0x2022)
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", header, 0x98, 0x20B, 14, 0, len(code), 0, 0, 0x1000, 0x1000,
                     0x180000000, 0x1000, 0x200, 10, 0, 10, 0, 10, 0, 0, total, 0x1000, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)  # fmt: skip
    for index, entry in enumerate(directories):
        struct.pack_into("<II", header, 0x98 + 112 + 8 * index, *entry)
    struct.pack_into("<8sIIIIIIHHI", header, 0x98 + 240, b".text", total - 0x1000, 0x1000, total - 0x1000, 0x1000, 0, 0, 0, 0, 0x60000020)
    body = code.ljust(tables - 0x1000, b"\0") + bytes(blob)
    return bytes(header) + body.ljust((len(body) + 0xFFF & ~0xFFF), b"\0")


def make_ntdll(hooked=(), pdb=None) -> tuple:
    """ntdll with real-looking stubs.  Returns (image, {name: number})."""
    names = sorted(kernel.HANDLERS)
    code, exports, numbers = b"", {}, {}
    for number, name in enumerate(names):
        stub = b"\x4c\x8b\xd1\xb8" + struct.pack("<I", number)
        stub += bytes.fromhex("f604250803fe7f0175030f05c3cd2ec3") + bytes(8)
        if name in hooked:
            stub = b"\xe9\0\0\0\0" + stub[5:]
        exports[name] = exports["Zw" + name[2:]] = 0x1000 + len(code)
        numbers[name] = number
        code += stub
    exports["NtdllDefWindowProc_A"] = 0x1000 + len(code)  # starts with Nt, is not a stub
    code += b"\xc3" * 16
    return make_pe("ntdll.dll", code, exports, pdb=pdb), numbers


def make_kernel32(ntdll_exports: dict) -> tuple:
    source = f"""
    org {KERNEL32 + 0x1000:#x}
    sleep:                          ; Sleep(milliseconds)
        push rbx
        sub rsp, 0x30
        mov ebx, ecx
        imul rax, rbx, -10000
        mov [rsp+0x20], rax
        lea rdx, [rsp+0x20]
        xor ecx, ecx
        mov rax, {ntdll_exports['NtDelayExecution']:#x}
        call rax
        add rsp, 0x30
        pop rbx
        ret
    align 16
    guarded:                        ; calls its first argument through the CFG dispatcher
        sub rsp, 0x28
        mov rax, rcx
        mov rcx, rdx
        call [dispatch_pointer]
        add rsp, 0x28
        ret
    align 16
    dispatcher:                     ; would consult the CFG bitmap, which is not mapped
        mov r11, [0x7ff500000000]
        jmp rax
    align 16
    copy32:                         ; AVX memcpy of 32 bytes, as picked by the C runtime
        vmovdqu ymm0, [rdx]
        vmovdqu [rcx], ymm0
        vpcmpeqb xmm1, xmm0, [rdx]
        vpmovmskb eax, xmm1
        vzeroupper
        ret
    align 16
    ticks:
        rdtsc
        shl rdx, 32
        or rax, rdx
        ret
    align 16
    dispatch_pointer: dq dispatcher
    table: dq sleep, guarded, copy32, ticks, dispatch_pointer, gone
    align 4096
    gone:                           ; this page is paged out
        ret
    """
    code = asm(source)
    at = code.index(struct.pack("<Q", KERNEL32 + 0x1000), 0x40)
    sleep, guarded, copy32, ticks, pointer, gone = struct.unpack_from("<6Q", code, at)
    config = bytearray(0x140)
    struct.pack_into("<I", config, 0, 0x140)
    struct.pack_into("<Q", config, 0x78, pointer)
    exports = {"Sleep": sleep, "CallGuarded": guarded, "Copy32": copy32, "Ticks": ticks, "PagedOut": gone}
    exports = {name: address - KERNEL32 for name, address in exports.items()}
    return make_pe("kernel32.dll", code, exports, load_config=bytes(config)), exports


class FakeProcess(Source):
    def __init__(self, code: bytes, hooked=(), protection="PAGE_EXECUTE_READ"):
        ntdll, self.numbers = make_ntdll(hooked)
        self.ntdll = {n: NTDLL + 0x1000 + 32 * i for n, i in self.numbers.items()}
        kernel32, exports = make_kernel32(self.ntdll)
        self.kernel32 = {n: KERNEL32 + rva for n, rva in exports.items()}
        shared = bytearray(PAGE)
        struct.pack_into("<QI", shared, 0x14, TIME, TIME >> 32)
        struct.pack_into("<QI", shared, 0x08, 10**10, 0)
        struct.pack_into("<I", shared, 0x26C, 10)
        teb = bytearray(PAGE)
        struct.pack_into("<QQ", teb, 8, STACK + STACK_SIZE, STACK)
        struct.pack_into("<Q", teb, 0x30, TEB)
        struct.pack_into("<Q", teb, 0x60, PEB)
        self.data = {}
        self.place(NTDLL, ntdll)
        self.place(KERNEL32, kernel32)
        del self.data[self.kernel32["PagedOut"] & ~0xFFF]
        self.place(INJECTED, code)
        self.place(SHARED_DATA, bytes(shared))
        self.place(TEB, bytes(teb))
        self.place(PEB, bytes(PAGE))
        self.place(CONTEXT, bytes(PAGE))
        size = len(code) + 0xFFF & ~0xFFF
        super().__init__(
            pid=4321 & ~3, ppid=1000, peb=PEB,
            regions=[
                Region(INJECTED, INJECTED + size, protection),
                Region(PEB, TEB + PAGE, "PAGE_READWRITE"),
                Region(CONTEXT, CONTEXT + PAGE, "PAGE_READWRITE"),
                Region(STACK, STACK + STACK_SIZE, "PAGE_READWRITE"),
                Region(SHARED_DATA, SHARED_DATA + PAGE, "PAGE_READONLY"),
                Region(KERNEL32, KERNEL32 + len(kernel32), "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\System32\\kernel32.dll"),
                Region(NTDLL, NTDLL + len(ntdll), "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\System32\\ntdll.dll"),
            ],
            modules=[Module(KERNEL32, len(kernel32), "kernel32.dll"), Module(NTDLL, len(ntdll), "ntdll.dll")],
            processes=[Process(4, 0, "System"), Process(1000, 4, "explorer.exe"), Process(4320, 1000, "demo.exe")],
        )  # fmt: skip

    def place(self, address: int, data: bytes) -> None:
        for offset in range(0, len(data), PAGE):
            self.data[address + offset] = data[offset : offset + PAGE].ljust(PAGE, b"\0")

    def add_region(self, region: Region, data: bytes) -> None:
        self.regions.append(region)
        self.place(region.start, data)
        self.__post_init__()

    def load_page(self, address):
        if address in self.data:
            return self.data[address], PRESENT
        region = self.region_at(address)
        if region is None:
            return None, ABSENT
        return (bytes(PAGE), ZERO) if region.private else (None, SWAPPED)

    def start(self, argument=CONTEXT) -> dict:
        """Registers of a new thread that begins at the injected code."""
        rsp = STACK + STACK_SIZE - 0x1008
        page = bytearray(PAGE)
        struct.pack_into("<Q", page, rsp & 0xFFF, SENTINEL)
        self.data[rsp & ~0xFFF] = bytes(page)
        return {"rip": INJECTED, "rsp": rsp, "rcx": argument, "eflags": 0x202, "gs_base": TEB, "mxcsr": 0x1F80}


def demo_process(**options) -> FakeProcess:
    """The program in demo/, with its payload loaded."""
    payload = (Path(__file__).parents[1] / "demo" / "build" / "payload.bin").read_bytes()
    process = FakeProcess(payload, **options)
    names = "NtOpenFile NtCreateFile NtReadFile NtWriteFile NtClose NtAllocateVirtualMemory NtProtectVirtualMemory"
    context = struct.pack("<Q7I", process.kernel32["Sleep"], *(process.numbers[n] for n in names.split()))
    process.place(CONTEXT, context)
    return process


def watching_process() -> tuple:
    """Sleeps, then asks for each page of WATCHED whether it was written.  Returns (process, page table entries)."""
    ask = """
        mov qword [rsp+0x60], 1
        mov r10, -1
        xor edx, edx
        mov r8d, {page:#x}
        mov r9d, 0x1000
        lea rax, [rsp+0x68]
        mov [rsp+0x28], rax
        lea rax, [rsp+0x60]
        mov [rsp+0x30], rax
        lea rax, [rsp+0x70]
        mov [rsp+0x38], rax
        mov eax, {number}
        syscall
    """
    names = FakeProcess(b"\xc3")
    pages = range(WATCHED, WATCHED + 0x9000, PAGE)
    code = "".join(ask.format(page=page, number=names.numbers["NtGetWriteWatch"]) for page in pages)
    process = FakeProcess(asm(f"sub rsp, 0x88\nmov ecx, 1000\nmov rax, {names.kernel32['Sleep']:#x}\ncall rax\n{code}add rsp, 0x88\nret"))
    # Windows marked the pages 1, 3 and 8.  Page 0 is in use and changed, 2 and 3 are in use and clean; 4 is in
    # transition, where bit 6 belongs to the protection; 5 was never used; 6 is open for writes, 7 was changed,
    # 8 is in use and clean, and its mark is in the second byte
    process.add_region(Region(WATCHED, WATCHED + 0x9000, "PAGE_READWRITE", watch=0b100001010), b"used")
    return process, {WATCHED + 0x2000: 0x1025, WATCHED + 0x3000: 0x1025, WATCHED + 0x4000: 0x18C0 ^ 1 << 45,
                     WATCHED + 0x6000: 0x1023, WATCHED + 0x7000: 0x1061, WATCHED + 0x8000: 0x1025}


def asking_process() -> tuple:
    """Sleeps, then asks for MemoryRegionInformation about one page of each range and writes the answers to a file."""
    first, path = 0x20000000, "\\Windows\\a.nls"
    ranges = [
        Region(first, first + 0x9000, "PAGE_READWRITE", kind=0x20000, commit=0x3000, node=2),
        Region(first + 0x10000, first + 0x15000, "PAGE_EXECUTE_WRITECOPY", False, "\\a.dll", kind=0x1000000, commit=0x1000),
        Region(first + 0x20000, first + 0x22000, "PAGE_READONLY", False, path, kind=0x40000, commit=0),
        Region(first + 0x30000, first + 0x33000, "PAGE_READWRITE", False, kind=0x8000000, commit=0),
    ]
    ask = """
        mov r10, -1
        mov edx, {page:#x}
        mov r8d, 3
        lea r9, [rsp+{at:#x}]
        mov qword [rsp+0x28], 48
        mov qword [rsp+0x30], 0
        mov eax, {number}
        syscall
    """
    names = FakeProcess(b"\xc3")
    code = "".join(ask.format(page=r.start + 0x1000, at=0x80 + 48 * i, number=names.numbers["NtQueryVirtualMemory"]) for i, r in enumerate(ranges))
    code += f"""
        mov r10d, 0x44
        xor edx, edx
        xor r8d, r8d
        xor r9d, r9d
        lea rax, [rsp+0x60]
        mov [rsp+0x28], rax
        lea rax, [rsp+0x80]
        mov [rsp+0x30], rax
        mov qword [rsp+0x38], {48 * len(ranges)}
        mov qword [rsp+0x40], 0
        mov qword [rsp+0x48], 0
        mov eax, {names.numbers['NtWriteFile']}
        syscall
    """
    process = FakeProcess(asm(f"sub rsp, 0x208\nmov ecx, 1000\nmov rax, {names.kernel32['Sleep']:#x}\ncall rax\n{code}add rsp, 0x208\nret"))
    for region in ranges:
        process.add_region(region, bytes(PAGE))
    return process, {}


def add_timer(process: FakeProcess) -> None:
    """Code from demo/waits_payload.c that a thread pool timer runs in 90 seconds."""
    process.place(NTDLL, make_ntdll(pdb=(NTDLL_GUID, 1, b"ntdll.pdb"))[0])
    payload = (Path(__file__).parents[1] / "demo" / "build" / "waits_timer.bin").read_bytes()
    names = "NtCreateFile NtWriteFile NtClose"
    heap = bytearray(PAGE)
    timer, pool, context = HEAP + 0x200, HEAP + 0x800, HEAP + 0xC00
    struct.pack_into("<IIQ", heap, 0x200, 1, 0, NTDLL + TIMER_TABLE)
    struct.pack_into("<QQ", heap, 0x200 + 80, TIMER_CODE, context)
    struct.pack_into("<QQQ", heap, 0x200 + 144, pool, timer + 152, timer + 152)
    struct.pack_into("<q", heap, 0x200 + 328, 10**10 + 90 * 10**7)
    heap[0x200 + 352] = 1
    struct.pack_into("<QQ4I", heap, 0xC00, 0, 0, 90000, *(process.numbers[n] for n in names.split()))
    process.add_region(Region(TIMER_CODE, TIMER_CODE + PAGE, "PAGE_EXECUTE_READ"), payload)
    process.add_region(Region(HEAP, HEAP + PAGE, "PAGE_READWRITE"), bytes(heap))


def ntdll_symbols() -> dict:
    """The few symbols and types Thaw needs, in the format of Volatility."""
    structure = lambda name: {"kind": "struct", "name": name}  # noqa: E731
    base = lambda name: {"kind": "base", "name": name}  # noqa: E731
    member = {"Refcount": 0, "VFuncs": 8, "Callback": 80, "Context": 88, "Pool": 144, "PoolObjectLinks": 152}
    timer = {"DueTime": (328, base("long long")), "Period": (348, base("unsigned long")), "Inserted": (352, base("unsigned char"))}
    kind = lambda size, fields: {"kind": "struct", "size": size, "fields": {n: {"offset": o, "type": t} for n, (o, t) in fields.items()}}  # noqa: E731
    inner = {"CleanupGroupMember": (0, structure("_TPP_CLEANUP_GROUP_MEMBER"))}
    outer = {"CleanupGroupMember": (72, structure("_TPP_CLEANUP_GROUP_MEMBER"))}
    names = {"Timer": TIMER_TABLE, "Wait": 0x28, "Work": 0x30, "Io": 0x38, "Alpc": 0x40}
    integer = lambda size, signed: {"kind": "int", "size": size, "signed": signed, "endian": "little"}  # noqa: E731
    return {
        "metadata": {
            "format": "6.2.0", "producer": {"name": "thaw tests", "version": "1", "datetime": "2026-12-29T00:00:00"},
            "windows": {"pdb": {"GUID": NTDLL_GUID, "age": 1, "database": "ntdll.pdb", "machine_type": 0x8664}},
        },
        "base_types": {
            "long long": integer(8, True), "unsigned long": integer(4, False), "pointer": integer(8, False),
            "unsigned char": {**integer(1, False), "kind": "char"},
        },
        "user_types": {
            "_TPP_CLEANUP_GROUP_MEMBER": kind(200, {n: (o, base("long long")) for n, o in member.items()}),
            "_TP_TIMER": kind(360, timer), "_TP_WAIT": kind(472, timer), "_TP_WORK": kind(240, inner),
            "_TP_IO": kind(288, inner), "_TP_ALPC": kind(296, outer),
        },
        "enums": {},
        "symbols": {f"Tpp{n}pCleanupGroupMemberVFuncs": {"address": a} for n, a in names.items()},
    }  # fmt: skip


def count_pages(monkeypatch) -> list:
    """How many pages all traces together have in Unicorn, after every change of that number."""
    held, counts = set(), [0]
    add, remove = unicorn.Uc.mem_map, unicorn.Uc.mem_unmap

    def count(change, function):
        def wrapper(uc, address, size, *rest):
            function(uc, address, size, *rest)
            if address != DOOR:
                change((id(uc), address))
                counts.append(len(held))
        return wrapper

    monkeypatch.setattr(unicorn.Uc, "mem_map", count(held.add, add))
    monkeypatch.setattr(unicorn.Uc, "mem_unmap", count(held.remove, remove))
    return counts
