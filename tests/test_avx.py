"""Run the same AVX code on this CPU and in the emulator, then compare the results."""
import ctypes, mmap, random, struct, subprocess

import pytest
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_64, Uc
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSP

from thawcore import avx

CASES = """
mov rax,-1
mov rcx,-1
vmovdqu ymm0,[rdi]
vmovups xmm1,[rdi+32]
vmovdqa ymm2,ymm0
vpxor ymm3,ymm3,ymm3
vpcmpeqb ymm4,ymm0,[rdi+64]
vpcmpeqw ymm9,ymm0,[rdi+64]
vpmovmskb eax,ymm4
vpminub ymm5,ymm0,ymm1
vpor ymm6,ymm0,ymm1
vpandn ymm7,ymm0,ymm1
vpand xmm8,xmm0,xmm1
vpbroadcastb ymm10,xmm0
vpbroadcastd ymm11,[rdi+4]
vinserti128 ymm12,ymm0,xmm1,1
vextracti128 xmm13,ymm0,1
vpaddb ymm14,ymm0,ymm6
vpsubd ymm15,ymm0,ymm6
vmovq rcx,xmm0
mov r9,-1
vmovd r9d,xmm0
vmovd xmm1,eax
vxorps ymm2,ymm2,ymm6
vptest ymm0,ymm6
setc dl
setz dh
movzx edx,dx
vptest ymm3,ymm3
setz r8b
movzx r8d,r8b
"""
# After the registers were stored: a single number.  From memory it clears the rest of the register, from a register it does not
SCALARS = """
vmovsd xmm10,[rdi+8]
vmovss xmm12,[rdi+20]
vmovsd xmm14,xmm0,xmm1
vmovss xmm15,xmm1,xmm0
vmovsd xmm0,xmm0,xmm15
vmovsd [rdi+900],xmm1
vmovss [rdi+916],xmm1
vmovdqu [rdi+928],ymm10
vmovdqu [rdi+960],ymm12
vmovdqu [rdi+992],ymm14
vmovdqu [rdi+1024],ymm15
vmovdqu [rdi+1056],ymm0
"""
DUMP = "".join(f"vmovdqu [rdi+{256 + 32 * i}],ymm{i}\n" for i in range(16))
TAIL = "mov [rdi+800],rax\nmov [rdi+808],rcx\nmov [rdi+816],rdx\nmov [rdi+824],r8\nmov [rdi+864],r9\nvzeroupper\nvmovups [rdi+832],ymm0\nret\n"


def has_avx2():
    try:
        return "avx2" in open("/proc/cpuinfo").read()
    except OSError:
        return False


@pytest.mark.skipif(not has_avx2(), reason="host CPU has no AVX2")
def test_matches_real_cpu(tmp_path):
    source = tmp_path / "a.asm"
    source.write_text("bits 64\npush rbx\npop rbx\n" + CASES + DUMP + SCALARS + TAIL)
    subprocess.check_call(["nasm", "-fbin", "-o", tmp_path / "a.bin", source])
    code = (tmp_path / "a.bin").read_bytes()
    page = mmap.mmap(-1, 0x1000, prot=7)
    page.write(code)
    native = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(ctypes.addressof(ctypes.c_char.from_buffer(page)))
    rng = random.Random(1)
    for _ in range(50):
        data = bytes(rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256))) for _ in range(256))
        real = ctypes.create_string_buffer(data, 4096)
        native(ctypes.addressof(real))
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(0x10000, 0x1000); uc.mem_map(0x20000, 0x2000)
        uc.mem_write(0x10000, code + b"\xcc" * 8); uc.mem_write(0x20000, data)
        uc.reg_write(UC_X86_REG_RDI, 0x20000); uc.reg_write(UC_X86_REG_RSP, 0x21F00)
        uc.mem_write(0x21F00, struct.pack("<Q", 0x10000 + len(code)))

        def special(uc, rip, size, _):
            assert avx.execute(uc, bytes(uc.mem_read(rip, 15)), rip, lambda a, n: True), hex(rip)

        for address in avx.find(code, 0x10000):
            uc.hook_add(UC_HOOK_CODE, special, begin=address, end=address)
        uc.hook_add(UC_HOOK_INTR, lambda uc, n, _: uc.emu_stop())
        uc.emu_start(0x10000, 0x10000 + len(code))
        assert bytes(uc.mem_read(0x20000, 1088)) == real.raw[:1088]


def test_a_masked_move_of_a_single_number_is_not_known():
    """AVX-512 forms have the same names, but the second operand may be a mask."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x20000, 0x1000); uc.reg_write(UC_X86_REG_RDI, 0x20000)
    for code in ("62f1ff091007", "62f1ff091107", "62f1f70910c2", "62f17e091007"):  # vmovsd/vmovss with {k1}: load, store, registers
        code = bytes.fromhex(code)
        assert "k1" in avx.describe(code, 0x10000)
        assert not avx.execute(uc, code, 0x10000, lambda a, n: True)
