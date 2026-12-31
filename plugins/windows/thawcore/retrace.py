# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""The way back from a system call to a library function that is still running, and to its arguments.

The .pdata that describes this is often not in the image, because programs do not use it.  But every x64 function ends
with the reverse of its beginning: it restores the registers of its caller, frees its part of the stack and returns.
So the code itself tells, when it is followed to that end without being run.
"""

import bisect
import struct
from typing import Dict, Iterator, List, Optional, Tuple

import capstone
from capstone import x86

from . import lookup, unwind
from .source import PAGE, Source

KEPT = "rbx rbp rsi rdi r12 r13 r14 r15".split()  # what a function has to preserve
VECTORS = [f"xmm{i}" for i in range(6, 16)]  # the same
LOST = "rax rcx rdx r8 r9 r10 r11".split() + [f"xmm{i}" for i in range(6)]  # what a call may change
ARGUMENTS = "rcx rdx r8 r9".split()
FULL = {part: name for name, *parts in (
    ("rax", "eax", "ax", "al", "ah"), ("rbx", "ebx", "bx", "bl", "bh"), ("rcx", "ecx", "cx", "cl", "ch"),
    ("rdx", "edx", "dx", "dl", "dh"), ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"), ("rbp", "ebp", "bp", "bpl"),
    ("rsp", "esp", "sp", "spl"), *((f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8, 16)),
    *((f"xmm{i}", f"ymm{i}") for i in range(16)),
) for part in (name, *parts)}  # fmt: skip
MOVES = {"mov": 8, "movaps": 16, "movups": 16, "movdqa": 16, "movdqu": 16, "movapd": 16, "movupd": 16}
READS = "bt cmp div idiv imul mul nop test".split()  # all others may write to memory that is their first operand: capstone does not tell for each
MAX_STEPS, MAX_STORED, MAX_FRAMES, MAX_FUNCTION, MAX_STACK = 4000, 256, 64, 0x1000, 0x8000

_disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_disassembler.detail = True


class Walk:
    """What is known at one place in a function.  A value is a number, a name if it is not known, None if it was lost."""

    def __init__(self, read, regs: Dict[str, object], stack: Optional[Dict[int, Tuple[int, object]]] = None, top: int = 0, shared=(1 << 64, 1 << 64)):
        self.read, self.regs = read, dict(regs)
        self.stack = dict(stack or {})  # what the code stored on the way: address -> size, value
        self.top = top  # where the return address is, 0 if nothing has to be forgotten: a function restores what it saved
        self.shared = list(shared)  # the lowest addresses that others may have been told, before and behind the return address

    def copy(self) -> "Walk":
        return Walk(self.read, self.regs, self.stack, self.top, self.shared)

    def reachable(self, address: int) -> bool:
        return self.shared[address > self.top] <= address

    def forget(self, end: int = 0) -> None:
        """Something was written, and it is not known where: by another function, or through a pointer."""
        for slot, (size, _) in list(self.stack.items()) if self.top else ():
            if self.regs["rsp"] <= slot < end or self.reachable(slot):
                self.stack[slot] = size, None

    def meet(self, other: "Walk") -> bool:
        """Two ways come together: keep what is the same on both.  True if that is less than before."""
        regs = {name: value if other.regs[name] == value else None for name, value in self.regs.items()}
        stack = dict(self.stack)
        for address in {*self.stack, *other.stack}:
            mine, its = self.stack.get(address, (0, None)), other.stack.get(address, (0, None))
            if mine != its:
                stack[address] = max(mine[0], its[0]), None
        shared = list(map(min, self.shared, other.shared))
        less = (regs, stack, shared) != (self.regs, self.stack, self.shared)
        self.regs, self.stack, self.shared = regs, stack, shared
        return less

    def address(self, insn, op) -> Optional[int]:
        base = self.regs.get(insn.reg_name(op.mem.base)) if op.mem.base else None
        return base + op.mem.disp if isinstance(base, int) and not op.mem.index and not op.mem.segment else None

    def load(self, address: Optional[int], size: int) -> object:
        if address is None:
            return None
        for start, (length, value) in self.stack.items():
            if start < address + size and address < start + length:
                return value if (start, length) == (address, size) else None
        data = self.read(address, size)
        return int.from_bytes(data, "little") if data else None

    def share(self, insn, op) -> Optional[int]:
        """Somebody may write to what begins at this address.  Its size is not known, but no return address is in it."""
        address = start = self.address(insn, op)
        if address is None and op.mem.index and any(isinstance(self.regs.get(insn.reg_name(part)), int) for part in (op.mem.base, op.mem.index)):
            start = self.regs["rsp"]  # one of several things on the stack
        if start is not None:
            self.tell(start)
        return address

    def tell(self, start: int) -> None:
        self.shared[start > self.top] = min(self.shared[start > self.top], start)

    def write(self, insn, value: object) -> None:
        op = insn.operands[0]
        address = self.address(insn, op)
        self.store(address, op.size, value)
        if address is None:
            self.share(insn, op)
            self.forget()

    def store(self, address: Optional[int], size: int, value: object) -> None:
        if address is not None:
            for start in [a for a, (length, _) in self.stack.items() if a < address + size and address < a + length]:
                del self.stack[start]
            self.stack[address] = size, value

    def apply(self, insn) -> bool:
        """The effect of an instruction.  False if the stack pointer is lost."""
        regs, name, ops = self.regs, insn.mnemonic, insn.operands
        size = MOVES.get(name)
        if name == "push":
            regs["rsp"] -= 8
            self.store(regs["rsp"], 8, regs.get(insn.reg_name(ops[0].reg)) if ops[0].type == x86.X86_OP_REG else None)
        elif name == "pop" and ops[0].type == x86.X86_OP_REG:
            value = self.load(regs["rsp"], 8)
            regs["rsp"] += 8
            regs[insn.reg_name(ops[0].reg)] = value
        elif name == "call":
            regs.update(dict.fromkeys(LOST))
            top = regs["rsp"] + 0x20  # its arguments on the stack are its own, and there is always room for four
            while top in self.stack:
                top += 8
            self.forget(top)
        elif size and ops[0].type == x86.X86_OP_MEM:
            self.write(insn, regs.get(insn.reg_name(ops[1].reg)) if ops[1].type == x86.X86_OP_REG else None)
        elif size and ops[0].size == size and ops[1].type != x86.X86_OP_IMM:
            where = self.load(self.address(insn, ops[1]), size) if ops[1].type == x86.X86_OP_MEM else regs.get(insn.reg_name(ops[1].reg))
            regs[insn.reg_name(ops[0].reg)] = where
            if isinstance(where, int):  # a copy of the stack pointer: an address, as from lea
                self.tell(where)
        elif name == "lea" and ops[0].size == 8:
            regs[insn.reg_name(ops[0].reg)] = self.share(insn, ops[1])
        elif name in ("add", "sub") and insn.reg_name(ops[0].reg) == "rsp" and ops[1].type == x86.X86_OP_IMM:
            regs["rsp"] += ops[1].imm if name == "add" else -ops[1].imm
        else:
            for register in insn.regs_access()[1]:
                if insn.reg_name(register) in FULL:
                    regs[FULL[insn.reg_name(register)]] = None
            if name.endswith("cmpxchg"):
                regs["rax"] = None  # capstone does not tell this either
            if ops and ops[0].type == x86.X86_OP_MEM and name not in READS and regs["rsp"] is not None:
                self.write(insn, None)
        return isinstance(regs["rsp"], int)


def _instruction(read, at: int):
    code = read(at, 15) or read(at, PAGE - at % PAGE)
    return next(_disassembler.disasm(code, at, 1), None) if code else None


def follow(read, start: int, regs: Dict[str, object]) -> Iterator[Walk]:
    """Every return of a function that is at ``start``.

    Ways that meet are followed once: what is still to be restored cannot depend on the way that led there.
    """
    todo, seen = [(start, Walk(read, regs))], set()
    while todo:
        at, walk = todo.pop()
        while at not in seen and len(seen) < MAX_STEPS:
            seen.add(at)
            insn = _instruction(read, at)
            if insn is None:
                break
            at += insn.size
            if insn.mnemonic.startswith("ret"):
                yield walk
                break
            if insn.group(capstone.CS_GRP_JUMP):
                if insn.operands[0].type != x86.X86_OP_IMM:
                    break
                target = insn.operands[0].imm
                if insn.mnemonic == "jmp":
                    at = target
                else:
                    todo.append((target, Walk(read, walk.regs, walk.stack)))
            elif insn.group(capstone.CS_GRP_INT) or insn.mnemonic == "ud2" or not walk.apply(insn):
                break


def arrive(read, start: int, regs: Dict[str, object], goal: int) -> Optional[Walk]:
    """What is known at ``goal`` whichever way led there from ``start``, None if a way is out of sight."""
    todo, known = [(start, Walk(lambda *_: None, regs, top=regs["rsp"]))], {}  # what is in memory now may not be what was there then
    for _ in range(MAX_STEPS):
        if not todo:
            return known.get(goal)
        at, walk = todo.pop()
        if at not in known:
            known[at] = walk
        elif not known[at].meet(walk):
            continue
        walk, insn = known[at].copy(), _instruction(read, at)
        if insn is None or walk.regs["rsp"] is None or len(walk.stack) > MAX_STORED:
            return None
        if insn.mnemonic.startswith("ret") or insn.group(capstone.CS_GRP_INT) or insn.mnemonic == "ud2":
            continue
        if not insn.group(capstone.CS_GRP_JUMP):
            if not walk.apply(insn):
                return None
        elif insn.operands[0].type == x86.X86_OP_IMM:
            todo.append((insn.operands[0].imm, walk.copy()))
        elif walk.regs["rsp"] != regs["rsp"] or insn.operands[0].type == x86.X86_OP_REG or insn.operands[0].mem.index:
            return None  # not another function that takes over, but a way inside this one
        if insn.mnemonic != "jmp":
            todo.append((at + insn.size, walk))
    return None


def leave(read, regs: Dict[str, object]) -> Optional[Dict[str, object]]:
    """Registers of the caller, None if they are not certain."""
    ends = [walk.regs for walk in follow(read, regs["rip"], {**regs, "rip": None})]
    names = ["rsp", *KEPT, *VECTORS]
    if not ends or any(end[name] is None or end[name] != ends[0][name] for end in ends for name in names):
        return None
    ret = read(ends[0]["rsp"], 8)
    return {**{name: ends[0][name] for name in names}, "rsp": ends[0]["rsp"] + 8, "rip": int.from_bytes(ret, "little")} if ret else None


def step(source: Source, regs: Dict[str, object], tables: Dict[int, unwind.Unwinder]) -> Optional[Dict[str, object]]:
    """Registers of the caller of a function that has made a call, None if they are not certain."""
    module = source.module_at(regs["rip"])
    if module is None:
        return None
    try:
        if module.base not in tables:
            tables[module.base] = unwind.Unwinder(source.read, module.base)
        if tables[module.base].function(regs["rip"]):
            outside = dict(regs)  # what is half done if a page is missing must not be used
            tables[module.base].step(outside)
            return outside
    except unwind.UnwindError:
        pass  # the usual case: this part of the image is missing
    return leave(source.read, regs)


def _arguments(source: Source, start: int, count: int, inside: Dict[str, object], outside: Dict[str, object]) -> Optional[List[int]]:
    """What the function that begins at ``start`` was called with, from where it keeps that during a call of its own."""
    rsp = outside["rsp"] - 8
    entry = {**outside, "rip": None, "rsp": rsp, **{name: name for name in LOST}}
    walk = arrive(source.read, start, entry, inside["rip"])
    if walk is None or walk.regs["rsp"] != inside["rsp"]:
        return None  # this return address does not belong to the function
    if any(rsp + 0x28 < at + size and at < rsp + 8 * count + 8 for at, (size, _) in walk.stack.items()):
        return None  # the arguments after the fourth are not what they were
    if any(map(walk.reachable, range(rsp + 0x28, rsp + 8 * count + 8, 8))):
        return None  # or maybe not
    values = []
    for name in ARGUMENTS[:count]:
        places = [inside[register] for register in KEPT if walk.regs[register] == name]
        for address, (_, value) in walk.stack.items():
            mine = value == name and inside["rsp"] <= address < rsp + 0x28
            data = source.read(address, 8) if mine else None
            places += [int.from_bytes(data, "little")] if data else []
        if len(set(places)) != 1:
            return None
        values.append(places[0])
    return values


def rewind(source: Source, lookups: Dict[int, str], regs: Dict[str, int]) -> Optional[Dict[str, int]]:
    """The thread waits in a system call.  If one of these functions made it, registers at the start of the function."""
    starts = sorted(start for start, name in lookups.items() if lookup.FUNCTIONS[name][0] in lookup.REWOUND)

    def owner(address: int) -> int:
        index = bisect.bisect_right(starts, address) - 1
        return starts[index] if index >= 0 and address - starts[index] < MAX_FUNCTION else 0

    if source.wow64:
        return None
    # Most threads have no such address on the stack, and need no closer look
    region, rsp = source.region_at(regs["rsp"]), regs["rsp"]
    pages = range(rsp & ~(PAGE - 1), min(region.end, rsp + MAX_STACK), PAGE) if region else ()
    if not any(owner(word) for page in pages for word in struct.unpack("<512Q", source.page(page)[0] or bytes(PAGE))):
        return None
    ret = source.read(rsp, 8)
    known = {name: regs.get(name.replace("xmm", "ymm"), name) for name in [*KEPT, *VECTORS]}
    inside: Optional[Dict[str, object]] = {**known, "rip": int.from_bytes(ret or b"", "little"), "rsp": rsp + 8}
    found, tables = None, {}
    for _ in range(MAX_FRAMES):
        outside = step(source, inside, tables)
        if outside is None:
            break
        start = owner(inside["rip"])
        arguments = _arguments(source, start, lookup.FUNCTIONS[lookups[start]][1], inside, outside) if start else None
        if arguments:
            kept = {name.replace("xmm", "ymm"): value for name, value in outside.items() if value != name}
            found = {**kept, "rip": start, "rsp": outside["rsp"] - 8, **dict(zip(ARGUMENTS, arguments))}
        inside = outside
    return found
