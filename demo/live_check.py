"""Compare Thaw's prediction with reality, on a live Windows machine and without admin rights.

    python demo/live_check.py

1. Starts demo.exe and reads the memory of this one process while the payload sleeps.
2. Lets Thaw predict what happens once the "go" file exists.
3. Creates the file for real and compares the result file with the prediction.

This exercises the engine with the machine's own DLLs.  It does not cover the parts that
read kernel structures; those need a full memory image.
"""
import ctypes as C
import pathlib
import re
import struct
import subprocess
import sys
import time
from ctypes import wintypes as W

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "plugins" / "windows"))
from thawcore import engine, explore, source  # noqa: E402

GO, RESULT = (pathlib.Path(r"C:\ProgramData") / f"thaw_demo_{n}.txt" for n in ("go", "result"))
k, nt, ps = C.WinDLL("kernel32", use_last_error=True), C.WinDLL("ntdll"), C.WinDLL("psapi")
H, P, S = W.HANDLE, C.c_void_p, C.c_size_t
k.OpenProcess.restype = k.OpenThread.restype = H
k.ReadProcessMemory.argtypes = [H, P, P, S, C.POINTER(S)]
k.VirtualQueryEx.argtypes = [H, P, P, S]; k.VirtualQueryEx.restype = S
k.SuspendThread.argtypes = k.ResumeThread.argtypes = k.CloseHandle.argtypes = [H]
k.GetThreadContext.argtypes = [H, P]
nt.NtQueryInformationThread.argtypes = nt.NtQueryInformationProcess.argtypes = [H, C.c_int, P, W.ULONG, P]
ps.GetMappedFileNameW.argtypes = [H, P, W.LPWSTR, W.DWORD]
assert not GO.exists() and not RESULT.exists(), "demo files already exist"
demo = subprocess.Popen([str(HERE / "build" / "demo.exe")], stdout=subprocess.PIPE, text=True)
try:
    line = demo.stdout.readline()
    print(line.strip())
    pid, tid, code = re.search(r"pid (\d+), thread (\d+), code at (\w+)", line).groups()
    pid, tid, code = int(pid), int(tid), int(code, 16)
    time.sleep(3)
    process, thread = k.OpenProcess(0x410, False, pid), k.OpenThread(0x4A, False, tid)
    k.SuspendThread(thread)
    raw = C.create_string_buffer(1232 + 16); at = (C.addressof(raw) + 15) & ~15
    C.memset(at, 0, 1232); C.memmove(at + 0x30, struct.pack("<I", 0x10000B), 4)
    assert k.GetThreadContext(thread, at), C.get_last_error()
    context = C.string_at(at, 1232)
    names = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip".split()
    regs = dict(zip(names, struct.unpack_from("<17Q", context, 0x78)))
    regs["eflags"], regs["mxcsr"] = struct.unpack_from("<I", context, 0x44)[0], struct.unpack_from("<I", context, 0x34)[0]
    for i in range(16): regs[f"ymm{i}"] = int.from_bytes(context[0x1A0 + 16 * i:][:16], "little")
    info = C.create_string_buffer(48); assert nt.NtQueryInformationThread(thread, 0, info, 48, None) == 0
    teb = struct.unpack_from("<Q", info, 8)[0]
    assert nt.NtQueryInformationProcess(process, 0, info, 48, None) == 0
    peb, ppid = struct.unpack_from("<Q", info, 8)[0], struct.unpack_from("<Q", info, 40)[0]
    parts, blobs, address, done = {}, {}, 0, S()
    info = C.create_string_buffer(48)
    while address < 1 << 47 and k.VirtualQueryEx(process, address, info, 48):
        base, start, _, _, size, state, protection, kind = struct.unpack("<QQIIQIII", info.raw[:44])
        if state == 0x1000:
            name = C.create_unicode_buffer(600)
            mapped = kind != 0x20000 and ps.GetMappedFileNameW(process, base, name, 600)
            parts.setdefault(start, []).append((base + size, protection & 0xFF, kind, name.value if mapped else ""))
            buffer = C.create_string_buffer(size) if size <= 64 << 20 else None
            if buffer and k.ReadProcessMemory(process, base, buffer, size, C.byref(done)):
                blobs[base] = buffer.raw
        address = base + size
    k.ResumeThread(thread)

    flags = {value: name for name, value in engine.PAGE_FLAGS.items()}
    regions, modules = [], []
    for start, pieces in parts.items():
        end, (_, protection, kind, path) = pieces[-1][0], pieces[0]
        image = kind == 0x1000000
        shown = "PAGE_EXECUTE_WRITECOPY" if image else flags.get(protection, "PAGE_READWRITE")
        regions.append(source.Region(start, end, shown, kind == 0x20000, path))
        if image:
            modules.append(source.Module(start, end - start, path.rsplit("\\", 1)[-1].lower()))

    class Live(source.Source):
        def load_page(self, address):
            for base, data in blobs.items():
                if base <= address < base + len(data):
                    return data[address - base : address - base + source.PAGE], source.PRESENT
            return None, source.SWAPPED if self.region_at(address) else source.ABSENT

    frozen = engine.Process(Live(pid=pid, ppid=ppid, peb=peb, regions=regions, modules=modules))
    print("Windows build", sys.getwindowsversion().build, "|", len(frozen.table.names), "system calls,", len(frozen.table.inferred), "inferred")
    predicted = None
    for trace in explore.explore(frozen, engine.State(regs | {"rax": 0, "gs_base": teb})):
        print(f"\ntrace {trace.label}:", f"what if {trace.question.choice}" if trace.question else "as the image is")
        for event in trace.new:
            print("  ", event.name, event.origin, event.target, event.detail, "->", event.result, event.basis)
        for artifact in trace.artifacts:
            predicted = artifact.data if artifact.kind == "file" else predicted
    print("\npredicted:", predicted)
    GO.write_text("go"); began = time.time()
    while not RESULT.exists() and time.time() - began < 45 and demo.poll() is None: time.sleep(0.5)
    time.sleep(0.5)
    actual = RESULT.read_bytes() if RESULT.exists() else None
    print(f"actual:    {actual} (after {time.time() - began:.0f} s)")
    print("MATCH" if actual and actual == predicted else "DIFFERENT")
finally:
    demo.kill()
    for file in (GO, RESULT):
        file.unlink(missing_ok=True)
