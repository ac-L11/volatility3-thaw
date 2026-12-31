"""Every system call against arguments that no honest program would pass."""
import random
import struct

import pytest
from fakewin import CONTEXT, INJECTED, FakeProcess
from test_core import trace
from thawcore import engine, kernel
from thawcore.nt.base import Handle

TOP = 1 << 64
NUMBERS = (0, 1, 2, 5, 7, 16, 35, 0x40, 0x1000, 0x12007, 0x12017, 0x1201F, 0x7FFFFFFF, 0xFFFFFFFF, 1 << 32)
WRONG = (TOP - 1, TOP - 2, TOP - 8, TOP - 0x1000, 1 << 63, 1 << 47, (1 << 47) - 8, (1 << 47) - 0x11000)
GOOD = (CONTEXT, CONTEXT + 0x100, CONTEXT + 0x208, CONTEXT + 0x800, CONTEXT + 0xFFC, INJECTED)
HANDLES = (TOP - 1, TOP - 1, TOP - 2, 0x70000, 0x70004, 0x70008, 0x7000C, 0x70010, 0x270)


def pick(rng, count):
    return [rng.choice(rng.choice((NUMBERS, WRONG, GOOD, HANDLES))) for _ in range(count)]


def attributes(at, name):
    """OBJECT_ATTRIBUTES at ``at``, followed by the name."""
    text = name.encode("utf-16-le")
    return struct.pack("<6QHHIQ", 48, 0, at + 48, 0, 0, 0, len(text), len(text), 0, at + 64) + text


def world():
    kinds = [("file", "\\??\\c:\\a"), ("socket", "\\Device\\Afd"), ("section", ""), ("process", "pid 4320"), ("process", "pid 1000")]
    handles = {0x70000 + 4 * i: Handle(kind, name, TOP - 1 if kind == "section" else 0) for i, (kind, name) in enumerate(kinds)}
    return kernel.World(handles, 0x70014, {"\\??\\c:\\a": b"text"})


@pytest.fixture(scope="module")
def processes():
    source = FakeProcess(b"\xc3")
    return engine.Process(source), engine.Process(source, b"reply")


@pytest.mark.parametrize("name", sorted(kernel.HANDLERS))
def test_no_mixture_of_arguments_ends_the_analysis(processes, name):
    """Each argument, and all memory they point to, is picked on its own."""
    rng = random.Random(name)
    for number in range(100):
        page = struct.pack("<512Q", *pick(rng, 512))
        if number % 2:
            page = attributes(CONTEXT, "\\??\\C:\\a").ljust(0x100, b"\0") + attributes(CONTEXT + 0x100, "\\Device\\Afd").ljust(0x100, b"\0") + page[0x200:]
        state = engine.State(processes[0].source.start(), {CONTEXT: page}, world(), last_unbacked=INJECTED)
        run = engine.Engine(processes[number % 3 == 0], state)
        for _ in range(20):
            args = pick(rng, 12)
            for index in kernel.NARROW.get(name, ()):
                args[index] &= 0xFFFFFFFF
            others = kernel.alternatives(kernel.Call(name, run, args))
            kernel.answer(kernel.Call(name, run, args, rng.choice((None, "x", *others))))
        for base, (size, _) in run.world.allocations.items():  # the code writes to what it got, and runs it
            run.world.allocations[base] = size, 0x40
            run.ensure(base, 1), run.ensure(base + size - 1, 1)
        run.stop = "end"
        run.run()  # only saves the code that is left in memory


# Every call has to be in one of these three, so that a new one cannot forget its 32-bit
# arguments or its question.  NARROW needs at least the 32-bit arguments that the answer uses.
NARROW = {
    "NtAllocateVirtualMemory": (4, 5), "NtAllocateVirtualMemoryEx": (3, 4), "NtProtectVirtualMemory": (3,),
    "NtFreeVirtualMemory": (3,), "NtQueryVirtualMemory": (2,), "NtCreateSection": (1, 4, 5), "NtMapViewOfSection": (7, 8, 9),
    "NtUnmapViewOfSectionEx": (2,), "NtGetWriteWatch": (1,),
    "NtOpenFile": (1, 4, 5), "NtCreateFile": (1, 5, 6, 7, 8, 10), "NtReadFile": (6,), "NtWriteFile": (6,),
    "NtQueryVolumeInformationFile": (3, 4), "NtQueryDirectoryFile": (6, 7), "NtQueryDirectoryFileEx": (6, 7, 8),
    "NtQueryInformationFile": (3, 4), "NtSetInformationFile": (3, 4), "NtDeviceIoControlFile": (5, 7, 9), "NtDuplicateObject": (4, 5, 6),
    "NtOpenKey": (1,), "NtOpenKeyEx": (1, 3), "NtCreateKey": (1, 3, 5), "NtQueryValueKey": (2, 4), "NtSetValueKey": (2, 3, 5),
    "NtOpenEvent": (1,), "NtOpenSemaphore": (1,), "NtOpenMutant": (1,), "NtCreateEvent": (1, 3), "NtCreateSemaphore": (1, 3, 4),
    "NtCreateMutant": (1,), "NtReleaseSemaphore": (1,), "NtWaitForMultipleObjects": (0, 2), "NtWaitForMultipleObjects32": (0, 2),
    "NtCreateTimer": (1, 3), "NtSetTimer": (5,), "NtSetTimerEx": (1, 3),
    "NtOpenProcess": (1,), "NtOpenThread": (1,), "NtCreateThreadEx": (1, 6), "NtTerminateProcess": (1,), "NtTerminateThread": (1,),
    "NtQueryInformationProcess": (1, 3), "NtSetInformationProcess": (1, 3), "NtSetInformationThread": (1, 3),
    "NtQueryInformationThread": (1, 3), "NtQueueApcThreadEx2": (2,),
    "NtQuerySystemInformation": (0, 2), "NtOpenProcessToken": (1,), "NtOpenProcessTokenEx": (1, 2),
    "NtUserGetMessage": (2, 3), "NtUserPeekMessage": (2, 3, 4), "NtUserMsgWaitForMultipleObjectsEx": (0, 2, 3, 4),
    "NtUserPostQuitMessage": (0,), "NtQueryObject": (1, 3),
    "NtQueryKey": (1, 3), "NtSetInformationKey": (1, 3),
    "NtUserIsClipboardFormatAvailable": (0,), "NtUserGetClipboardData": (0,), "NtUserSetClipboardData": (0,),
    "NtUserConvertMemHandle": (1,), "NtUserCreateLocalMemHandle": (2,),
}  # fmt: skip
WINDOW_MESSAGES = ("timer message arrives", "key press arrives", "program is told to quit")
WALLET = ("clipboard holds a wallet address",)
# call, arguments that matter, what to ask.  All others point to the name of a file that is not there.
QUESTIONS = [
    ("NtOpenFile", {}, ("file exists",)), ("NtCreateFile", {7: 1}, ("file exists",)), ("NtCreateFile", {7: 2}, ()),
    ("NtQueryAttributesFile", {}, ("file exists",)), ("NtQueryFullAttributesFile", {}, ("file exists",)),
    ("NtDeviceIoControlFile", {5: 0x12007}, ("host accepts",)), ("NtDeviceIoControlFile", {5: 0x12017}, ("host answers",)),
    ("NtDeviceIoControlFile", {5: 0x1201F}, ()), ("NtDeviceIoControlFile", {5: 0x1200C, 9: 20}, ("client connects",)),
    ("NtDeviceIoControlFile", {5: 0x1200C, 9: 19}, ()), ("NtDeviceIoControlFile", {5: 0x12037}, ()),
    ("NtOpenKey", {}, ("key exists",)), ("NtOpenKeyEx", {}, ("key exists",)),
    ("NtQueryValueKey", {2: 2, 4: 16}, ("value is 1",)), ("NtQueryValueKey", {2: 2, 4: 15}, ()), ("NtQueryValueKey", {2: 1, 4: 16}, ()),
    ("NtOpenMutant", {}, ("mutant exists",)), ("NtOpenMutant", {2: 0}, ()), ("NtOpenMutant", {0: TOP - 8}, ()), ("NtOpenEvent", {}, ("event exists",)),
    ("NtOpenSemaphore", {}, ("semaphore exists",)),
    ("NtCreateMutant", {}, ("mutant already exists",)), ("NtCreateMutant", {2: 0}, ()), ("NtCreateMutant", {0: TOP - 8}, ()),
    ("NtWaitForSingleObject", {0: 0x40}, ("object signaled",)), ("NtWaitForSingleObject", {0: 0}, ()), ("NtWaitForSingleObject", {2: 0}, ()),
    ("NtWaitForMultipleObjects", {0: 1, 2: 1}, ("object signaled",)), ("NtWaitForMultipleObjects", {0: 1, 2: 1, 4: 0}, ()), ("NtWaitForMultipleObjects", {0: 65, 2: 1}, ()),
    ("NtWaitForMultipleObjects32", {0: 1, 2: 1}, ("object signaled",)), ("NtWaitForMultipleObjects32", {0: 1, 2: 1, 4: 0}, ()),
    ("NtCreateUserProcess", {}, ("process starts",)),
    ("NtSuspendThread", {0: 0x40}, ("thread was running",)), ("NtSuspendThread", {0: 0x40, 1: 0}, ()), ("NtSuspendThread", {}, ()),
    ("NtResumeThread", {0: 0x40}, ("thread was suspended",)), ("NtResumeThread", {0: TOP - 2}, ()), ("NtAlertResumeThread", {0: 0x40}, ("thread was suspended",)),
    ("NtGetContextThread", {0: 0x40, 1: CONTEXT + 0x200}, ("registers can be read",)), ("NtGetContextThread", {0: TOP - 2, 1: CONTEXT + 0x200}, ()),
    ("NtGetContextThread", {0: 0x40}, ()),
    *[("NtQueryInformationProcess", {1: kind}, ("debugger present",)) for kind in (7, 0x1E, 0x1F)], ("NtQueryInformationProcess", {1: 0}, ()),
    ("NtQuerySystemInformation", {0: 35, 2: 2}, ("debugger present",)), ("NtQuerySystemInformation", {0: 5}, ()),
    ("NtQuerySystemInformation", {0: 35, 1: TOP - 8, 2: 2}, ()),
    ("NtUserGetMessage", {2: 0, 3: 0}, WINDOW_MESSAGES), ("NtUserGetMessage", {2: 0x100, 3: 0x109}, WINDOW_MESSAGES[1:]),
    ("NtUserGetMessage", {}, WINDOW_MESSAGES[2:]), ("NtUserPeekMessage", {2: 0, 3: 0, 4: 0}, WINDOW_MESSAGES),
    ("NtUserPeekMessage", {2: 0x113, 3: 0, 4: 0x980001}, (WINDOW_MESSAGES[0], WINDOW_MESSAGES[2])),
    ("NtUserPeekMessage", {2: 0x112, 3: 0x100, 4: 1}, (WINDOW_MESSAGES[0], WINDOW_MESSAGES[2])),  # all but 0x100 to 0x112
    ("NtUserPeekMessage", {2: 0, 3: 0, 4: 0x400001}, ()), ("NtUserWaitMessage", {}, WINDOW_MESSAGES),
    ("NtUserGetAsyncKeyState", {}, ("key is pressed",)), ("NtUserGetKeyState", {}, ("key is pressed",)),
    *[(name, {0: kind}, others) for name in ("NtUserGetClipboardData", "NtUserIsClipboardFormatAvailable") for kind, others in (
        (1, WALLET), (7, WALLET), (13, WALLET), (2, ()))], ("NtUserGetClipboardSequenceNumber", {}, WALLET),
    *[("NtUserMsgWaitForMultipleObjectsEx", {0: count, 2: limit, 3: mask, 4: flags}, others) for limit in (0, 50, 0xFFFFFFFF) for count, mask, flags, others in (
        (0, 0x4FF, 0, WINDOW_MESSAGES), (1, 0x4FF, 6, (*WINDOW_MESSAGES, "object signaled")), (1, 0x40, 0, ("object signaled",)), (0, 0x40, 0, ()),
        (64, 0x4FF, 0, ()), (1, 0x4FF, 1, ()), (0, 0x4FF, 8, ()))],
]  # fmt: skip
NEITHER = """
    NtWriteVirtualMemory NtReadVirtualMemory NtUnmapViewOfSection NtResetWriteWatch NtDeleteFile NtFlushBuffersFile
    NtDeleteKey NtDeleteValueKey NtEnumerateKey NtEnumerateValueKey NtSetEvent
    NtResetEvent NtClearEvent NtReleaseMutant NtYieldExecution NtDelayExecution NtWaitForWorkViaWorkerFactory
    NtRemoveIoCompletion NtRemoveIoCompletionEx NtQueryPerformanceCounter NtQuerySystemTime NtQueueApcThread NtQueueApcThreadEx
    NtSetContextThread NtSuspendProcess NtResumeProcess NtWaitForAlertByThreadId NtCancelTimer
    NtTestAlert NtContinue NtContinueEx NtClose NtOpenSection NtOpenThreadToken NtOpenThreadTokenEx
    NtAdjustPrivilegesToken NtLoadDriver NtFlushInstructionCache
    NtUserOpenClipboard NtUserCloseClipboard NtUserEmptyClipboard NtUserAddClipboardFormatListener
""".split()


def test_no_call_forgets_its_32bit_arguments_or_its_question(processes):
    asking = {name for name, _, _ in QUESTIONS}
    assert sorted(kernel.HANDLERS) == sorted({*NARROW, *asking, *NEITHER})
    assert not set(NEITHER) & {*NARROW, *asking}
    assert kernel.NARROW == NARROW
    page = attributes(CONTEXT, "\\??\\C:\\a.txt")
    state = engine.State(processes[0].source.start(), {CONTEXT: page.ljust(0x1000, b"\0")})
    run = engine.Engine(processes[0], state)
    for name, special, expected in QUESTIONS + [(name, {}, ()) for name in kernel.HANDLERS if name not in asking]:
        args = [special.get(index, CONTEXT) for index in range(12)]
        assert (name, special, kernel.alternatives(kernel.Call(name, run, args))) == (name, special, expected)
    known = kernel.World(objects={"\\??\\c:\\a.txt": "mutant"}, files={"\\??\\c:\\a.txt": b""})
    run = engine.Engine(processes[0], engine.State(state.regs, state.pages, known))
    for name in ("NtOpenFile", "NtQueryAttributesFile", "NtOpenKey", "NtOpenMutant", "NtCreateMutant"):
        assert kernel.alternatives(kernel.Call(name, run, [CONTEXT] * 12)) == ()  # it is there already


@pytest.mark.parametrize("handle, name", [(0x304, "<handle 0x304>"), (0x70000, "\\??\\c:\\a")], ids=("image", "trace"))
def test_both_calls_that_list_a_folder_give_the_same_answer(processes, handle, name):
    """They differ behind the eighth argument: (one entry, name, restart) or (flags, name).  No file is known, so each says that it was the last one."""
    page = attributes(CONTEXT, "*.*").ljust(0x1000, b"\xcc")
    pattern = CONTEXT + 48
    for call, rest in [("NtQueryDirectoryFile", (1, pattern, 0)), ("NtQueryDirectoryFile", (0, 0, 1)),
                       *[("NtQueryDirectoryFileEx", (flags, p)) for flags in (0, 1, 2, 3, 0x18) for p in (0, pattern)]]:  # fmt: skip
        run = engine.Engine(processes[0], engine.State(processes[0].source.start(), {CONTEXT: page}, world()))
        args = [handle, 0, 0, 0, CONTEXT + 0x200, CONTEXT + 0x400, 0x400, 3, *rest, 0, 0]
        reply = kernel.answer(kernel.Call(call, run, args[:12]))
        assert (reply.status, reply.basis, reply.target) == (0x80000006, "assumed", name)
        assert kernel.status_name(reply.status) == "NO_MORE_FILES" and not reply.stop
        assert run.read(CONTEXT, 0x1000) == page[:0x200] + struct.pack("<QQ", 0x80000006, 0) + page[0x210:] and len(run.world.handles) == 5


def query(kind, buffer, length, p_length=0):
    return f"""
    sub rsp, 0x38
    mov r10d, {kind}
    mov rdx, {buffer:#x}
    mov r8d, {length:#x}
    mov r9, {p_length:#x}
    mov eax, {{NtQuerySystemInformation}}
    syscall
    add rsp, 0x38
    ret
    """


@pytest.mark.parametrize("kind, buffer, length, p_length, result, basis", [
    (5, TOP - 1, 0, CONTEXT, "INFO_LENGTH_MISMATCH", "image"),  # only asks for the size
    (5, CONTEXT + 8, 0x347, CONTEXT, "INFO_LENGTH_MISMATCH", "image"),
    (5, CONTEXT + 8, 0x348, CONTEXT, "SUCCESS", "image"),
    (5, CONTEXT, 0x1000, 0, "SUCCESS", "image"),  # ends where the memory ends
    (5, TOP - 1, 0x1000, 0, "NOT_IMPLEMENTED", "unmodelled"),  # not aligned
    (5, CONTEXT + 2, 0xE00, 0, "NOT_IMPLEMENTED", "unmodelled"),
    (5, TOP - 8, 0x1000, 0, "ACCESS_VIOLATION", "image"),
    (5, 0, 0x1000, 0, "ACCESS_VIOLATION", "image"),
    (5, CONTEXT, 0x1001, 0, "ACCESS_VIOLATION", "image"),  # the last byte is outside
    (5, CONTEXT, 0x1000, TOP - 4, "ACCESS_VIOLATION", "image"),
    (35, CONTEXT + 1, 2, 0, "SUCCESS", "assumed"),
    (35, TOP - 1, 2, 0, "ACCESS_VIOLATION", "image"),
])  # fmt: skip
def test_system_information_checks_where_it_writes(kind, buffer, length, p_length, result, basis):
    (base,) = trace(query(kind, buffer, length, p_length))
    (event,) = [e for e in base.events if e.kind == "syscall"]
    assert (event.result, event.basis) == (result, basis)
    assert base.stop == "thread function returned"
    if p_length == CONTEXT:
        assert struct.unpack_from("<I", base.final.pages[CONTEXT])[0] == 0x348  # what the list needs


@pytest.mark.parametrize("base, size, result", [
    (0x7FFFFFFE0000, 0x10000, "SUCCESS"),  # the last bytes that a program can have
    (0x7FFFFFFE0000, 0x10001, "INVALID_PARAMETER"),
    (0x7FFFFFFF0000, 0x1000, "INVALID_PARAMETER"),
    (1 << 47, 0x1000, "INVALID_PARAMETER"),
    (TOP - 1, 0x1000, "INVALID_PARAMETER"),
])  # fmt: skip
def test_no_memory_outside_of_the_user_range(base, size, result):
    code = f"""
    sub rsp, 0x58
    mov rdi, {base:#x}
    mov [rsp+0x50], rdi
    mov qword [rsp+0x48], {size:#x}
    mov r10, -1
    lea rdx, [rsp+0x50]
    xor r8d, r8d
    lea r9, [rsp+0x48]
    mov dword [rsp+0x28], 0x3000
    mov dword [rsp+0x30], 0x40
    mov eax, {{NtAllocateVirtualMemory}}
    syscall
    test eax, eax
    js out
    mov byte [rdi], 0xC3
    out: add rsp, 0x58
    ret
    """
    (run,) = trace(code)
    (event,) = [e for e in run.events if e.kind == "syscall"]
    assert (event.result, event.basis) == (result, "image")
    assert run.stop == "thread function returned" and len(run.artifacts) == (result == "SUCCESS")
