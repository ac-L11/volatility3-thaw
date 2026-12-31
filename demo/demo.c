/* Demo host: puts payload.bin into private memory of its own process and starts a thread
 * there.  Take a memory image while it is running, then point Thaw at the image. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include "payload.h"

typedef struct {
    void (WINAPI *Sleep)(DWORD);
    unsigned open_file, create_file, read_file, write_file, close, allocate, protect;
} Context;

static unsigned number(const char *name)
{
    const unsigned char *stub = (const unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
    if (!stub || memcmp(stub, "\x4c\x8b\xd1\xb8", 4)) {
        printf("%s is hooked or missing, run the demo on a clean VM\n", name);
        ExitProcess(1);
    }
    return *(const unsigned *)(stub + 4);
}

int main(void)
{
    static Context context;
    context.Sleep = Sleep;
    context.open_file = number("NtOpenFile");
    context.create_file = number("NtCreateFile");
    context.read_file = number("NtReadFile");
    context.write_file = number("NtWriteFile");
    context.close = number("NtClose");
    context.allocate = number("NtAllocateVirtualMemory");
    context.protect = number("NtProtectVirtualMemory");

    DWORD old, thread_id;
    void *code = VirtualAlloc(NULL, sizeof payload, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(code, payload, sizeof payload);
    VirtualProtect(code, sizeof payload, PAGE_EXECUTE_READ, &old);
    HANDLE thread = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)code, &context, 0, &thread_id);
    printf("pid %lu, thread %lu, code at %p\nTake the memory image now. Ctrl+C ends the demo.\n",
           GetCurrentProcessId(), thread_id, code);
    fflush(stdout);
    WaitForSingleObject(thread, INFINITE);
    return 0;
}
