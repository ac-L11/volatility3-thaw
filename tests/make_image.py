#!/usr/bin/env python3
"""make_image.py ISF OUT: freeze the demo inside its Sleep call and write a raw image."""
import pathlib
import struct
import sys

sys.path[:0] = [str(pathlib.Path(__file__).parent), str(pathlib.Path(__file__).parents[1] / "plugins" / "windows")]
import fakewin
import winimage
from thawcore import engine


def freeze(source, state):
    """Run until the thread sleeps, then return its registers and fold memory back."""
    limits = engine.Limits()
    run = engine.Engine(engine.Process(source), state, limits)
    original = run._call

    def stop_in_sleep(choice=None):
        number = run.reg("rax") & 0xFFFFFFFF
        if run.process.table.names[number] == "NtDelayExecution":
            run.stop = "asleep"
        else:
            original(choice)

    run._call = stop_in_sleep
    run.run()
    assert run.stop == "asleep", run.stop
    for page, data in run.changed_pages().items():
        source.data[page] = data
    source._pages.clear()
    return {name: run.reg(name) for name in engine.REGISTERS}


def make(isf, protection="PAGE_EXECUTE_READ", timer=False, only_shared=None, watch=False, asks=False, file="", deleted=False, suspended=None, copied=None, based=fakewin.INJECTED, program=0, level=0, owner=lambda entry: entry, reading=False, **kernel):
    """``only_shared``: take the page with the system call stubs from both processes and
    leave it to the shared page table entry; the value is the entry of the demo.  ``owner`` and ``reading``: see ``winimage.build``.
    ``file``: the code of the demo is not private memory but an image from this file.  ``copied``: which of its 32 pages the
    demo has written to, with their page table entry, or None if they are where they were.  ``based``: where Windows had put this
    image at first.  ``program``: where the main program is, as the kernel remembers it.  ``level``: of protection of the demo.
    ``suspended`` and ``kernel``: see ``winimage.build``."""
    source, entries = fakewin.watching_process() if watch else fakewin.asking_process() if asks else (fakewin.demo_process(protection=protection), {})
    if timer:
        fakewin.add_timer(source)
    if file:
        region = source.region_at(fakewin.INJECTED)
        region.private, region.path, region.deleted = False, file, deleted
    if copied is not None:
        region.end, region.based = region.start + 32 * fakewin.PAGE, based
        source.place(region.start + fakewin.PAGE, bytes(31 * fakewin.PAGE))
        entries = {region.start + page * fakewin.PAGE: entry for page, entry in copied.items() if entry is not None}
    start = source.start()
    if suspended == "new":  # a library calls the function of the thread
        regs = {**dict.fromkeys(engine.REGISTERS, 0), **start, "rip": source.kernel32["CallGuarded"], "rcx": start["rip"], "rdx": start["rcx"]}
    else:
        regs = freeze(source, engine.State(start, last_unbacked=fakewin.INJECTED))
    regs.update(start=fakewin.INJECTED, tid=5000, suspended=suspended, kernel=kernel, reading=reading)
    if copied is not None:
        regs["protection"], regs["program"] = level, program
        regs["copied"] = [region.start + page * fakewin.PAGE for page, entry in copied.items() if entry is None]
    other = fakewin.FakeProcess(b"\xc3")
    other.pid, other.ppid = 1000, 4
    other.regions = [r for r in other.regions if r.start != fakewin.INJECTED]
    del other.data[fakewin.INJECTED]
    other.__post_init__()
    # The page with NtDelayExecution's stub left the working set of the demo, but the
    # second process still has it.  0x80 is an empty PTE that only has protection bits.
    page = source.ntdll["NtOpenFile"] & ~0xFFF
    missing, others, shared = {page: 0}, {}, {}
    if only_shared is not None:
        missing, others, shared = {page: only_shared}, {page: 0}, {page: source.data[page]}
    return winimage.build(isf, [(source, "demo.exe", {**missing, **entries}), (other, "explorer.exe", others)], regs, shared, owner), regs


def make_questions(isf, asked, wait=0, known=(), opened=(), level=0):
    """A thread that waits, then asks the kernel about threads and closes a "handle" for each value it was told.

    ``asked``: (handle, class, size) and so on.  ``wait``: the handle of a wait without a limit instead of a Sleep.
    The others: see ``winimage.build``."""
    kernel = fakewin.FakeProcess(b"\xc3")
    call = lambda name: f"mov eax, {kernel.numbers[name]}\nsyscall\n"  # noqa: E731
    code = f"sub rsp, 0x88\nmov ecx, 1000\nmov rax, {kernel.kernel32['Sleep']}\ncall rax\n"
    for handle, kind, size in asked:
        code += f"mov r10, {handle}\nmov edx, {kind}\nlea r8, [rsp+0x40]\nmov r9d, {size}\nmov qword [rsp+0x28], 0\n"
        code += "mov qword [r8], 0\n" + call("NtQueryInformationThread")
        code += "".join(f"mov r10, [rsp+{0x40 + 8 * i}]\n{call('NtClose')}" for i in range(size + 7 >> 3))
    source = fakewin.FakeProcess(fakewin.asm(f"org {fakewin.INJECTED:#x}\n{code}add rsp, 0x88\nret"))
    regs = freeze(source, engine.State(source.start(), last_unbacked=fakewin.INJECTED))
    regs.update(start=fakewin.INJECTED, tid=5000, known=dict(known), opened=dict(opened), level=level)
    if wait:
        regs["rip"] = source.ntdll["NtWaitForSingleObject"] + 0x14
        regs["known"].update(SystemCallNumber=source.numbers["NtWaitForSingleObject"], FirstArgument=wait)
    return winimage.build(isf, [(source, "demo.exe", {})], regs)


def make_calls(isf, page, calls, opened, **more):
    """A thread that waits, then makes these ``calls``: (name, arguments).  ``page``: what is at fakewin.CONTEXT.
    ``opened``: see ``winimage.handle_table``, ``more``: see ``winimage.build``."""
    kernel, code = fakewin.FakeProcess(b"\xc3"), "sub rsp, 0x88\nmov ecx, 1000\n"
    code += f"mov rax, {kernel.kernel32['Sleep']}\ncall rax\n"
    for name, *args in calls:
        for at, value in enumerate(args):
            code += f"mov rax, {value}\n" + (f"mov {('r10', 'rdx', 'r8', 'r9')[at]}, rax\n" if at < 4 else f"mov [rsp+{8 * at + 8}], rax\n")
        code += f"mov eax, {kernel.numbers[name]}\nsyscall\n"
    source = fakewin.FakeProcess(fakewin.asm(f"org {fakewin.INJECTED:#x}\n{code}add rsp, 0x88\nret"))
    source.place(fakewin.CONTEXT, page)
    regs = freeze(source, engine.State(source.start(), last_unbacked=fakewin.INJECTED))
    regs.update(start=fakewin.INJECTED, tid=5000, known={}, opened=opened, level=0, **more)
    return winimage.build(isf, [(source, "demo.exe", {})], regs)


def make_reads(isf, reads, opened, data, missing=(), ended=0, status=0x103, wait=0):
    """A thread that waits, then asks for the basic information of the first process, reads 8 bytes for each (handle, address)
    and closes a "handle" for each value that it got.  explorer.exe has ``data``: address -> page, the ``missing`` ones
    are explained in ``winimage.build``.  ``ended``, ``status``: when it ended and with what.  ``wait``: see ``make_questions``."""
    kernel = fakewin.FakeProcess(b"\xc3")
    call = lambda name: f"mov eax, {kernel.numbers[name]}\nsyscall\n"  # noqa: E731
    close = lambda place: f"mov r10, [rsp+{place}]\n{call('NtClose')}"  # noqa: E731
    code = f"sub rsp, 0x88\nmov ecx, 1000\nmov rax, {kernel.kernel32['Sleep']}\ncall rax\n"
    code += f"mov qword [rsp+0x40], 0\nmov r10, {reads[0][0]}\nxor edx, edx\nlea r8, [rsp+0x40]\nmov r9d, 48\nmov qword [rsp+0x28], 0\n"
    code += call("NtQueryInformationProcess") + "".join(close(0x40 + 8 * i) for i in range(1, 6))
    for handle, address in reads:
        code += f"mov qword [rsp+0x40], 0\nmov r10, {handle}\nmov rdx, {address}\nlea r8, [rsp+0x40]\nmov r9d, 8\n"
        code += "mov qword [rsp+0x28], 0\n" + call("NtReadVirtualMemory") + close(0x40)
    source, other = fakewin.FakeProcess(fakewin.asm(f"org {fakewin.INJECTED:#x}\n{code}add rsp, 0x88\nret")), kernel
    regs = freeze(source, engine.State(source.start(), last_unbacked=fakewin.INJECTED))
    regs.update(start=fakewin.INJECTED, tid=5000, known={}, opened=dict(opened), level=0)
    if wait:
        regs["rip"] = source.ntdll["NtWaitForSingleObject"] + 0x14
        regs["known"].update(SystemCallNumber=source.numbers["NtWaitForSingleObject"], FirstArgument=wait)
    other.pid, other.ppid, other.ended, other.affinity, other.status = 1000, 4, ended, 0xF, status
    other.processes[0].priority = 13
    other.data.update(data)
    return winimage.build(isf, [(source, "demo.exe", {}), (other, "explorer.exe", dict(missing))], regs)


def make_alerts(isf, wow64=False, **queue):
    """A thread that waits, then makes every call that lets it run what is in its queue: before and after a function that
    it queues itself.  ``queue``: see ``winimage.queue_functions``."""
    source = fakewin.FakeProcess(b"\xc3")
    call = lambda name, *args: "".join(  # noqa: E731
        f"mov rax, {value}\n" + (f"mov {('r10', 'rdx', 'r8', 'r9')[at]}, rax\n" if at < 4 else f"mov [rsp+{8 * at + 8}], rax\n") for at, value in enumerate(args)
    ) + f"mov eax, {source.numbers[name]}\nsyscall\n"  # fmt: skip
    data, handle = fakewin.CONTEXT + 0x800, fakewin.CONTEXT + 0x808
    calls = [("NtTestAlert",), ("NtDelayExecution", 1, data), ("NtWaitForSingleObject", 0x40, 1, data), ("NtWaitForMultipleObjects", 1, handle, 1, 1, data),
             ("NtUserMsgWaitForMultipleObjectsEx", 0, 0, 1, 0, 2), ("NtDelayExecution", 0, data)]  # fmt: skip
    asked = "".join(call(*one) for one in calls)
    code = f"sub rsp, 0x88\nmov ecx, 1000\nmov rax, {source.kernel32['Sleep']}\ncall rax\n"
    code += asked + call("NtQueueApcThread", -2, fakewin.INJECTED, 1, 2, 3) + asked
    source = fakewin.FakeProcess(fakewin.asm(f"org {fakewin.INJECTED:#x}\n{code}add rsp, 0x88\nret"))
    page = bytearray(fakewin.PAGE)  # the registers for NtContinue, one second, and the handle
    struct.pack_into("<I", page, 0x30, 0x100003)
    struct.pack_into("<17Q", page, 0x78, 0, 0x11, 0x22, *[0] * 5, 0x33, 0x44, *[0] * 6, source.ntdll["NtClose"])
    struct.pack_into("<qQ", page, 0x800, -10_000_000, 0x40)
    source.place(fakewin.CONTEXT, bytes(page))
    source.wow64 = wow64
    regs = freeze(source, engine.State(source.start(), last_unbacked=fakewin.INJECTED))
    regs.update(start=fakewin.INJECTED, tid=5000, queue=queue)
    return winimage.build(isf, [(source, "demo.exe", {})], regs)


def make_pending(isf, name, status, looks=4, state=5, **wait):
    """A thread that is in the system call ``name``, then closes a "handle" for each of the 32-bit values at ``status``,
    where 0xCC is before.  ``state``: of the thread, 5 if it waits.  ``wait``: see ``winimage.wait_for_requests``."""
    source = fakewin.FakeProcess(b"\xc3")
    code = f"sub rsp, 0x28\nmov ecx, 1000\nmov rax, {source.kernel32['Sleep']}\ncall rax\n"
    for place in range(status, status + 4 * looks, 4):
        code += f"mov rax, {place}\nmov r10d, [rax]\nmov eax, {source.numbers['NtClose']}\nsyscall\n"
    source = fakewin.FakeProcess(fakewin.asm(f"org {fakewin.INJECTED:#x}\n{code}add rsp, 0x28\nret"))
    source.place(status & ~0xFFF, b"\xcc" * fakewin.PAGE)
    regs = freeze(source, engine.State(source.start(), last_unbacked=fakewin.INJECTED))
    regs.update(start=fakewin.INJECTED, tid=5000, state=state, wait=wait, rip=source.ntdll[name] + 0x14)
    regs["known"] = {"SystemCallNumber": source.numbers[name], "FirstArgument": 0x70000}
    return winimage.build(isf, [(source, "demo.exe", {})], regs)


if __name__ == "__main__":
    data, _ = make(pathlib.Path(sys.argv[1]))
    pathlib.Path(sys.argv[2]).write_bytes(data)
    print(f"{len(data) >> 20} MiB")
