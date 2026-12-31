#!/usr/bin/env python3
"""Build demo.exe, waits.exe and demo32.exe.  Needs only `pip install ziglang pefile`."""
import pathlib
import subprocess
import sys

import pefile

HERE = pathlib.Path(__file__).resolve().parent
CC = [sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-windows-gnu"]
CC32 = [sys.executable, "-m", "ziglang", "cc", "-target", "x86-windows-gnu"]


DEMO = {
    "go_path": rb"\??\C:\ProgramData\thaw_demo_go.txt",
    "result_path": rb"\??\C:\ProgramData\thaw_demo_result.txt",
    "message": b"Thaw demo: second stage ran\r\n",
    "stage2": bytes.fromhex("b8d2040000c3"),  # mov eax, 1234; ret
}
ROLES = ("timer", "queue", "message", "key", "late")  # see waits_payload.c


def build_payload(out: pathlib.Path, name: str, constants: dict, flags=(), source="payload.c", cc=CC) -> bytes:
    prefix = "_" if cc is CC32 else ""  # how 32-bit compilers name symbols
    # Constants live in the code section: the payload is one block that runs at any address
    (out / "strings.h").write_text("".join(
        f'__asm__(".section .text$b,\\"xr\\"\\n{prefix}{name}: .byte {",".join(str(b ^ 0x5A) for b in data)}\\n.text");\n'
        f'extern __attribute__((visibility("hidden"))) const volatile u8 {name}[{len(data)}];\n'
        for name, data in constants.items()
    ))
    flags = ["-Os", "-ffreestanding", "-fno-stack-protector", "-fno-sanitize=all", "-mno-stack-arg-probe", "-nostdlib", "-I", out, *flags]
    subprocess.check_call(cc + flags + ["-Wl,--entry=entry", "-o", out / f"{name}.exe", HERE / source])
    image = pefile.PE(out / f"{name}.exe")
    code = [s for s in image.sections if s.Name.startswith(b".text")]
    assert len(code) == 1, "all code and constants must share one section"
    text = code[0]
    assert image.OPTIONAL_HEADER.AddressOfEntryPoint == text.VirtualAddress, "entry must come first"
    payload = text.get_data()[: text.Misc_VirtualSize]
    (out / f"{name}.bin").write_bytes(payload)
    (out / f"{name}.h").write_text(f"static const unsigned char {name}[] = {{{','.join(map(str, payload))}}};\n")
    return payload


def build(out: pathlib.Path) -> bytes:
    out.mkdir(exist_ok=True)
    for role in ROLES:
        constants = {"result_path": rf"\??\C:\ProgramData\thaw_waits_{role}.txt".encode(), "message": f"Thaw demo: {role} fired\r\n".encode()}
        build_payload(out, f"waits_{role}", constants, [f"-DROLE_{role.upper()}"], "waits_payload.c")
    subprocess.check_call(CC + ["-Os", "-s", "-I", out, "-o", out / "waits.exe", HERE / "waits.c", "-luser32"])
    text = {"go_path": rb"C:\ProgramData\thaw_demo32_go.txt", "result_path": rb"C:\ProgramData\thaw_demo32_result.txt", "message": b"Thaw demo: 32-bit code ran\r\n"}
    text = {name: data + b"\0" * (name != "message") for name, data in text.items()}
    build_payload(out, "payload32", text, ["-mno-sse"], "payload32.c", CC32)
    for role in ("timer32", "queue32"):
        text = {"result_path": rf"C:\ProgramData\thaw_waits_{role}.txt".encode() + b"\0", "message": f"Thaw demo: {role} fired\r\n".encode()}
        build_payload(out, f"waits_{role}", text, ["-mno-sse", f"-DROLE_{role.upper()}"], "payload32.c", CC32)
    subprocess.check_call(CC32 + ["-Os", "-s", "-I", out, "-o", out / "demo32.exe", HERE / "demo32.c"])
    payload = build_payload(out, "payload", DEMO)
    subprocess.check_call(CC + ["-Os", "-s", "-I", out, "-o", out / "demo.exe", HERE / "demo.c"])
    return payload


if __name__ == "__main__":
    print(len(build(HERE / "build")), "bytes of payload; see demo.exe, waits.exe and demo32.exe in build/")
