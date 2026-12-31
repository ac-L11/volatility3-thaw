/* Types and direct system calls for position-independent demo code */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

typedef struct { u16 length, maximum; u16 *buffer; } UnicodeString;
typedef struct { u32 length; void *root; UnicodeString *name; u32 attributes; void *a, *b; } ObjectAttributes;
typedef struct { u64 status, information; } IoStatus;

__attribute__((naked, noinline, section(".text$c"))) static u32 direct_syscall(
    u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7, u64 a8, u64 a9, u64 a10, u64 a11, u64 number)
{
    __asm__("movq 0x60(%rsp), %rax\n movq %rcx, %r10\n syscall\n ret\n");
}
#define SYSCALL(n, a, b, c, d, e, f, g, h, i, j, k) \
    direct_syscall((u64)(a), (u64)(b), (u64)(c), (u64)(d), (u64)(e), (u64)(f), (u64)(g), (u64)(h), (u64)(i), (u64)(j), (u64)(k), n)

/* Text is XORed so that it does not show up in the image */
static __attribute__((noinline, section(".text$c"))) u16 decode(u16 *out, const volatile u8 *in, u16 count)
{
    for (u16 i = 0; i < count; i++) out[i] = (u16)(in[i] ^ 0x5A);
    return count * 2;
}
