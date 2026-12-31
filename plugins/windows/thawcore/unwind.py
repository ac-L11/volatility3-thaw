# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""x64 stack unwinding with the .pdata of a mapped image.

Windows keeps the user's r12-r15 and xmm6-xmm15 only implicitly: kernel functions
that need those registers save them on the kernel stack.  Unwinding the kernel stack
of a thread down to its trap frame gives them back.  Window and graphics calls
wait in win32k and other drivers, so the frames can belong to any kernel module.
"""

import bisect
import struct
from typing import Callable, Dict, Iterable, Iterator, Optional, Tuple

from . import pe

GPR = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()
Reader = Callable[[int, int], Optional[bytes]]


class UnwindError(Exception):
    pass


def _get(read: Reader, address: int, fmt: str):
    data = read(address, struct.calcsize(fmt))
    if data is None:
        raise UnwindError(f"unreadable memory at {address:#x}")
    return struct.unpack(fmt, data)


class Unwinder:
    def __init__(self, read: Reader, base: int, table: int = 0, size: int = 0):
        """``table`` and ``size`` of .pdata, for a module whose header may not be in memory."""
        self.read = read
        self.base = base
        if not table:
            rva, size = pe.data_directory(read, base, 3)
            table, size = base + rva, size if rva else 0
        self.table, self.count = table, size // 12

    def function(self, rip: int):
        rva, low, high = rip - self.base, 0, self.count
        while low < high:
            middle = (low + high) // 2
            entry = _get(self.read, self.table + 12 * middle, "<III")
            if rva < entry[0]:
                high = middle
            elif rva >= entry[1]:
                low = middle + 1
            else:
                return entry
        return None

    def step(self, regs: Dict[str, int], interrupted: bool = False) -> bool:
        """Undo one frame in place.  ``rip`` is a return address, or any place in a function that was ``interrupted``.

        Returns whether the frame was that of an interrupt, so that the new ``rip`` is any place as well.
        """
        if interrupted and self._leave(regs):
            return False
        entry = self.function(regs["rip"])
        if entry is None:  # leaf function
            self._pop_rip(regs)
            return False
        offset = regs["rip"] - self.base - entry[0]
        machine_frame = False
        for _ in range(32):  # chained unwind information
            info = self.base + entry[2]
            flags, prolog, count, frame = _get(self.read, info, "<4B")
            codes = _get(self.read, info + 4, f"<{count}H") if count else ()
            frame_reg = frame & 15
            if interrupted and frame_reg and offset < prolog:
                raise UnwindError("interrupted before its frame was complete")
            index = 0
            while index < count:
                at, op, arg = codes[index] & 0xFF, codes[index] >> 8 & 15, codes[index] >> 12
                extra = codes[index + 1 : index + 3]
                index += {1: 3 if arg else 2, 4: 2, 5: 3, 6: 2, 7: 3, 8: 2, 9: 3}.get(op, 1)
                if at > offset:
                    continue  # this part of the prologue has not run
                if index > count and op not in (6, 7):  # those change no register
                    raise UnwindError("the last unwind code is cut off")
                rsp = regs["rsp"]
                if op == 0:
                    regs[GPR[arg]] = _get(self.read, rsp, "<Q")[0]
                    regs["rsp"] = rsp + 8
                elif op == 1:
                    regs["rsp"] = rsp + (extra[0] | extra[1] << 16 if arg else extra[0] * 8)
                elif op == 2:
                    regs["rsp"] = rsp + arg * 8 + 8
                elif op == 3:
                    if not frame_reg:
                        raise UnwindError("no frame register")
                    regs["rsp"] = self._frame(regs, frame)
                elif op in (4, 5):
                    where = extra[0] * 8 if op == 4 else extra[0] | extra[1] << 16
                    regs[GPR[arg]] = _get(self.read, self._frame(regs, frame) + where, "<Q")[0]
                elif op in (8, 9):
                    where = extra[0] * 16 if op == 8 else extra[0] | extra[1] << 16
                    low, high = _get(self.read, self._frame(regs, frame) + where, "<QQ")
                    regs[f"xmm{arg}"] = low | high << 64
                elif op == 10:
                    rsp += 8 * arg
                    regs["rip"], _, _, regs["rsp"] = _get(self.read, rsp, "<4Q")
                    machine_frame = True
            if not flags >> 3 & 4:
                break
            entry = _get(self.read, info + 4 + 2 * (count + (count & 1)), "<III")
            offset = 1 << 32  # the whole parent prologue has run
        if not machine_frame:
            self._pop_rip(regs)
        return machine_frame

    def _leave(self, regs) -> bool:
        """Do the rest of a function that was interrupted while it returned: the unwind codes do not cover that part."""
        at, names = regs["rip"], []
        while True:
            code = _get(self.read, at, "<3B")
            high = code[0] == 0x41
            if code[high] & 0xF8 != 0x58:  # pop
                break
            names.append(GPR[8 * high + (code[high] & 7)])
            at += 1 + high
        if code[0] == 0xC3 or code[:2] == (0xF3, 0xC3):  # ret
            for name in names:
                regs[name] = _get(self.read, regs["rsp"], "<Q")[0]
                regs["rsp"] += 8
            self._pop_rip(regs)
            return True
        jump = code[code[0] >> 4 == 4 :]  # behind a prefix
        if names or jump[0] in (0xE9, 0xEB) or jump[0] == 0xFF and jump[1] >> 3 & 7 == 4:
            raise UnwindError("interrupted before a jump, which may leave the function")
        return False

    @staticmethod
    def _frame(regs, frame: int) -> int:
        """Base that register save offsets are relative to."""
        if frame & 15:
            if GPR[frame & 15] not in regs:  # retrace has only those that every function preserves
                raise UnwindError(f"{GPR[frame & 15]} is not known")
            return regs[GPR[frame & 15]] - (frame >> 4) * 16
        return regs["rsp"]

    def _pop_rip(self, regs) -> None:
        regs["rip"] = _get(self.read, regs["rsp"], "<Q")[0]
        regs["rsp"] += 8


def canonical(address: int) -> int:
    """Volatility drops the upper 16 bits of kernel addresses, stored pointers keep them."""
    return address | 0xFFFF << 48 if address >> 47 & 1 else address


def recover_user_registers(
    read: Reader,
    modules: Iterable[Tuple[int, ...]],
    kernel_stack: int,
    trap_frame: int,
    dispatcher: int,
    thread: int,
    cpu: Optional[Dict[str, int]] = None,
    user: Optional[Tuple[int, int]] = None,
    max_frames: int = 96,
) -> Optional[Dict[str, int]]:
    """r12-r15 and xmm6-xmm15 of a thread inside a system call.  ``cpu`` has the registers of the CPU that
    works on it, else a CPU left it, and ``kernel_stack`` is where the context switch saved the rest.

    ``modules`` are (base, size) of the kernel modules, optionally with address and size of
    their .pdata.  ``dispatcher`` is nt!KiSystemServiceCopyEnd, which calls every service.  Returns None unless a complete
    unwind arrives there, right below the trap frame, with the values that the dispatcher
    itself keeps in rbx (the thread) and rbp (the trap frame).

    ``user``: rip and rsp of a thread that was interrupted in user mode, for example by a page fault.  Then the unwind may
    also arrive exactly there, from a handler with the trap frame in rbp.  The result has rbx, rsi and rdi as well, and
    there is none unless each register was saved on the way.
    """
    kernel_stack, trap_frame, dispatcher, thread = map(canonical, (kernel_stack, trap_frame, dispatcher, thread))
    ranges = sorted((canonical(base), *rest) for base, *rest in modules)
    starts = [entry[0] for entry in ranges]
    unwinders: Dict[int, Unwinder] = {}
    names = [f"r{i}" for i in range(12, 16)] + [f"xmm{i}" for i in range(6, 16)]
    everything = {"rbx", "rsi", "rdi", *names}
    blank = {} if user else dict.fromkeys(GPR + names, 0)

    def owner(rip: int) -> Optional[Unwinder]:
        index = bisect.bisect_right(starts, rip) - 1
        if index < 0 or rip >= starts[index] + ranges[index][1]:
            return None
        if index not in unwinders:
            unwinders[index] = Unwinder(read, starts[index], *ranges[index][2:])
            if not unwinders[index].count:
                raise UnwindError(f"no unwind data for the module at {starts[index]:#x}")
        return unwinders[index]

    def places() -> Iterator[Dict[str, int]]:
        if cpu:
            yield {**cpu, **{f"xmm{i}": cpu[f"ymm{i}"] & (1 << 128) - 1 for i in range(6, 16)}}
            return
        # The switch frame layout is private to the kernel, so try each plausible return
        # address at the bottom of the stack and accept only a chain that ends correctly.
        # Checked in the kernel: SwapContext of builds 19041 and 26100 pushes rbp right behind it.
        # In both, that is 0x38 behind kernel_stack.  What is below are locals, and old return addresses among them.
        for slot in sorted(range(kernel_stack, kernel_stack + 0x80, 8), key=lambda slot: slot != kernel_stack + 0x38):
            rbp, rip = struct.unpack("<QQ", read(slot - 8, 16) or bytes(16))
            yield {**blank, "rip": rip, "rsp": slot + 8, "rbp": rbp}

    for regs in places():
        interrupted = cpu is not None
        try:
            unwinder = owner(regs["rip"])
            if unwinder is None or not interrupted and unwinder.function(regs["rip"]) is None:
                continue
            for _ in range(max_frames):
                before = regs["rbp"]
                interrupted = unwinder.step(regs, interrupted)
                if interrupted and before == trap_frame + 0x80 and (regs["rip"], regs["rsp"]) == user and everything <= regs.keys():
                    return {name: regs[name] for name in everything}
                if 0 < regs["rip"] - dispatcher <= 0x80 and 0 <= trap_frame - regs["rsp"] <= 0x100:
                    if regs.get("rbx") != thread or regs["rbp"] != trap_frame + 0x80:
                        break
                    return {name: regs.get(name, 0) for name in names}
                unwinder = owner(regs["rip"])
                if unwinder is None or regs["rsp"] > trap_frame:
                    break
        except UnwindError:
            continue
    return None
