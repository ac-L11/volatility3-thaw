# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Software versions of AVX instructions, which Unicorn 2.1 does not implement.

Windows picks AVX versions of memcpy, memset, strlen and similar routines when the
process starts.  That choice is frozen in the image, so resumed code runs into them.
Only the instructions used by such routines are covered, and the moves of a single
number, which .NET puts into the code that it makes.

Unicorn rejects 256-bit forms, but runs many 128-bit forms as if they were the old
two-operand SSE instructions, which silently gives wrong results.  AVX instructions
are therefore located in advance and never reach Unicorn.
"""

import re
from typing import Optional

import capstone
from capstone import x86
from unicorn import x86_const as uc_x86

from .source import PAGE

_disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_disassembler32 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_disassembler.detail = _disassembler32.detail = True

_MOVES = set(
    "vmovdqu vmovdqa vmovups vmovaps vmovupd vmovapd vmovntdq vmovntps vlddqu "
    "vmovd vmovq vmovsd vmovss vmovdqu64 vmovdqu32".split()
)
_BITWISE = {
    "xor": lambda a, b: a ^ b,
    "or": lambda a, b: a | b,
    "and": lambda a, b: a & b,
    "andn": lambda a, b: ~a & b,
}
# rdtsc, rdtscp, rdrand and rdseed with all prefixes: Unicorn would show the clock and the random numbers of the computer
# that Thaw runs on.  By their bytes, because Capstone does not know every combination of prefixes
HOST = re.compile(rb"([\x26\x2e\x36\x3e\x40-\x4f\x64-\x67\xf0\xf2\xf3]{0,13})\x0f(\x31|\x01\xf9|\xc7[\xf0-\xff])")
# These, AVX, iretq, and a register that goes to es, ss, ds or gs
_MARKERS = re.compile(rb"[\xc4\xc5\x62]|\x0f\x31|\x0f\x01\xf9|\x0f\xc7[\xf0-\xff]|\x48\xcf|\x8e[\xc0-\xc7\xd0-\xdf\xe8-\xef]")
_LANES = {"b": 1, "w": 2, "d": 4, "q": 8}
# Bytes of an instruction, instructions of a function, bytes of arguments
MAX_LENGTH, MAX_STEPS, MAX_ARGUMENTS = 15, 5000, 0x100
FAST_FAIL = 0x29
# Behind these, a function does not go on.  The far ones go to 64-bit code
_ENDS = {
    x86.X86_INS_INT3, x86.X86_INS_UD2, x86.X86_INS_HLT, x86.X86_INS_LJMP, x86.X86_INS_RETF, x86.X86_INS_RETFQ,
    x86.X86_INS_IRET, x86.X86_INS_IRETD,
}  # fmt: skip


def put(uc, address: int, data: bytes) -> None:
    """Write to memory, and let Unicorn forget the code that was there.

    It does that by itself for what the code writes, but not for ``mem_write``: the old code would run again.
    """
    uc.mem_write(address, data)
    end = address + len(data)
    # source: uc_invalidate_tb in Unicorn 2.1.4.  It only looks up the first address, so one call for each page
    for page in range(address & ~(PAGE - 1), end, PAGE):
        uc.ctl_remove_cache(max(page, address), min(page + PAGE, end))


def callee_pop(read, entry: int) -> int:
    """Bytes of arguments that a 32-bit function removes from the stack, -1 if its code does not tell.

    ``read(address, size)`` gives memory, None if a part is missing.  Follows every way through the function, and into
    another function if it ends with a jump there: that one then removes them.  The next ``ret`` in memory can belong to
    something else.  A way whose code is missing does not count.  But if two ways disagree, nobody knows which one is
    wrong: it may go on behind a call that never returns.
    """
    ways, seen, found = [(entry, None)], set(), set()
    while ways and len(seen) < MAX_STEPS:
        address, pushed = ways.pop()  # and what the instruction before it has put on the stack
        if address in seen:
            continue
        seen.add(address)
        code = read(address, MAX_LENGTH) or read(address, min(MAX_LENGTH, -address & 0xFFF)) or b""
        insn = next(_disassembler32.disasm(code, address, 1), None)
        if insn is None or insn.id in _ENDS or insn.id == x86.X86_INS_INT and insn.operands[0].imm == FAST_FAIL:
            continue
        operand = insn.operands[0] if insn.operands else None
        if insn.id == x86.X86_INS_RET and not pushed:
            found.add(operand.imm if operand else 0)
            continue
        if insn.id == x86.X86_INS_RET:
            target = _target(read, pushed)  # "push address; ret" is a jump.  Hooks have it
        else:
            target = _target(read, operand) if insn.group(x86.X86_GRP_JUMP) else None
            if insn.id != x86.X86_INS_JMP:
                ways.append((address + insn.size & 0xFFFFFFFF, operand if insn.id == x86.X86_INS_PUSH else None))
        if target is not None:
            ways.append((target & 0xFFFFFFFF, None))
    size = found.pop() if len(found) == 1 else -1
    return size if size <= MAX_ARGUMENTS and not size % 4 else -1  # else it was no code


def _target(read, operand) -> Optional[int]:
    """Where a jump of 32-bit code goes, None if only its registers tell."""
    if operand.type == x86.X86_OP_IMM:
        return operand.imm
    if operand.type == x86.X86_OP_MEM and not (operand.mem.base or operand.mem.index or operand.mem.segment):
        pointer = read(operand.mem.disp & 0xFFFFFFFF, 4)  # an imported function
        return int.from_bytes(pointer, "little") if pointer else None
    return None


def find(code: bytes, address: int, low: bool = False) -> list:
    """Addresses in a basic block that Unicorn must not execute itself.  Some may be in the middle of an instruction."""
    if not _MARKERS.search(code):
        return []
    return [
        insn.address
        for insn in (_disassembler32 if low else _disassembler).disasm(code, address)
        if insn.mnemonic == "iretq"
        or insn.op_str[:4] in ("es, ", "ss, ", "ds, ")
        or insn.op_str[:4] == "gs, " and not low
        or (insn.mnemonic[0] == "v" and insn.bytes[0] in (0xC4, 0xC5, 0x62))
    ] + [address + i for i in range(len(code)) if HOST.match(code, i)]


def describe(code: bytes, address: int, low: bool = False) -> str:
    """The first instruction, for messages."""
    insn = next((_disassembler32 if low else _disassembler).disasm(code, address, 1), None)
    return f"{insn.mnemonic} {insn.op_str}".strip() if insn else code.hex()


def _register(insn, reg: int) -> int:
    return getattr(uc_x86, "UC_X86_REG_" + insn.reg_name(reg).upper())


def _address(uc, insn, mem) -> int:
    address = mem.disp
    if mem.base == x86.X86_REG_RIP:
        address += insn.address + insn.size
    elif mem.base:
        address += uc.reg_read(_register(insn, mem.base))
    if mem.index:
        address += uc.reg_read(_register(insn, mem.index)) * mem.scale
    if mem.segment == x86.X86_REG_GS:
        address += uc.reg_read(uc_x86.UC_X86_REG_GS_BASE)
    elif mem.segment == x86.X86_REG_FS:
        address += uc.reg_read(uc_x86.UC_X86_REG_FS_BASE)
    return address & (1 << 8 * insn.addr_size) - 1


def execute(uc, code: bytes, rip: int, ensure, low: bool = False) -> bool:
    """Run one AVX instruction and advance RIP.  False if it is not covered.

    ``ensure(address, size)`` maps memory from the image and returns False on a fault.
    """
    insn = next((_disassembler32 if low else _disassembler).disasm(code, rip, 1), None)
    if insn is None or not insn.mnemonic.startswith("v"):
        return False
    name, ops = insn.mnemonic, insn.operands

    def load(op, size=None) -> int:
        size = size or op.size
        if op.type == x86.X86_OP_IMM:
            return op.imm
        if op.type == x86.X86_OP_REG:
            return uc.reg_read(_register(insn, op.reg)) & (1 << 8 * size) - 1
        address = _address(uc, insn, op.mem)
        if not ensure(address, size):
            raise MemoryError
        return int.from_bytes(uc.mem_read(address, size), "little")

    def store(op, value: int, size=None) -> None:
        size = size or op.size
        if op.type == x86.X86_OP_MEM:
            address = _address(uc, insn, op.mem)
            if not ensure(address, size):
                raise MemoryError
            put(uc, address, value.to_bytes(size, "little"))
            return
        reg = insn.reg_name(op.reg)
        if reg.startswith("xmm"):  # VEX writes clear the upper half
            uc.reg_write(getattr(uc_x86, "UC_X86_REG_Y" + reg[1:].upper()), value)
        elif reg.startswith("ymm"):
            uc.reg_write(_register(insn, op.reg), value)
        else:  # 32-bit writes clear the upper half as well
            wide = "r" + reg[1:] if reg[0] == "e" else reg.removesuffix("d")
            uc.reg_write(getattr(uc_x86, "UC_X86_REG_" + wide.upper()), value)

    def lanes(value: int, width: int, size: int):
        mask = (1 << 8 * width) - 1
        return [value >> 8 * i & mask for i in range(0, size, width)]

    def join(values, width: int) -> int:
        return sum(v << 8 * width * i for i, v in enumerate(values))

    try:
        if name in ("vzeroupper", "vzeroall"):
            for i in range(16):
                reg = getattr(uc_x86, f"UC_X86_REG_YMM{i}")
                keep = (1 << 128) - 1 if name == "vzeroupper" else 0
                uc.reg_write(reg, uc.reg_read(reg) & keep)
        elif name in _MOVES and len(ops) == 2:
            size = {"vmovd": 4, "vmovq": 8}.get(name) or min(op.size for op in ops)
            memory = ops[0].type == x86.X86_OP_MEM
            store(ops[0], load(ops[1], size), size if memory else None)
        elif name in ("vmovsd", "vmovss") and len(ops) == 3 and ops[1].size == 16:  # or it is a mask of AVX-512
            low_part = (1 << (64 if name == "vmovsd" else 32)) - 1
            store(ops[0], load(ops[1]) & ~low_part | load(ops[2]) & low_part)
        elif name.startswith(("vp", "vx", "vo", "va")) and len(ops) == 3 and (
            (operation := name[1:].lstrip("p").removesuffix("ps").removesuffix("pd")) in _BITWISE
        ):
            size = ops[0].size
            value = _BITWISE[operation](load(ops[1], size), load(ops[2], size))
            store(ops[0], value & (1 << 8 * size) - 1)
        elif name[:-1] in ("vpcmpeq", "vpminu", "vpadd", "vpsub") and len(ops) == 3:
            width, size = _LANES[name[-1]], ops[0].size
            ones = (1 << 8 * width) - 1
            function = {
                "vpcmpeq": lambda a, b: ones if a == b else 0,
                "vpminu": min,
                "vpadd": lambda a, b: a + b & ones,
                "vpsub": lambda a, b: a - b & ones,
            }[name[:-1]]
            pairs = zip(lanes(load(ops[1], size), width, size), lanes(load(ops[2], size), width, size))
            store(ops[0], join([function(a, b) for a, b in pairs], width))
        elif name == "vpmovmskb":
            value = load(ops[1])
            store(ops[0], sum((v >> 7) << i for i, v in enumerate(lanes(value, 1, ops[1].size))))
        elif name.startswith("vpbroadcast") and name[-1] in _LANES:
            width = _LANES[name[-1]]
            store(ops[0], join([load(ops[1], width)] * (ops[0].size // width), width))
        elif name in ("vinserti128", "vinsertf128"):
            shift = 128 * (ops[3].imm & 1)
            value = load(ops[1], 32) & ~(((1 << 128) - 1) << shift)
            store(ops[0], value | load(ops[2], 16) << shift)
        elif name in ("vextracti128", "vextractf128"):
            store(ops[0], load(ops[1], 32) >> 128 * (ops[2].imm & 1) & (1 << 128) - 1, 16)
        elif name == "vptest":
            size = ops[0].size
            a, b = load(ops[0], size), load(ops[1], size)
            flags = uc.reg_read(uc_x86.UC_X86_REG_EFLAGS) & ~0x8D5
            flags |= (0x40 if not a & b else 0) | (0x1 if not ~a & b else 0)
            uc.reg_write(uc_x86.UC_X86_REG_EFLAGS, flags)
        else:
            return False
    except (MemoryError, AttributeError):
        return False
    uc.reg_write(uc_x86.UC_X86_REG_RIP, rip + insn.size)
    return True
