/* Second demo host: code in private memory that waits without sleeping.
 *
 *   timer    a thread pool timer; no thread belongs to it until it fires
 *   queue    the same with the older CreateTimerQueueTimer
 *   message  a thread in a message loop with a timer
 *   key      a thread in a message loop that acts on a key press
 *   late     code in memory that is not executable.  A timer that calls NtContinue with a
 *            prepared set of registers changes that (VirtualProtect), and five seconds later
 *            another timer runs the code.
 *
 * usage: waits.exe [seconds until everything fires, default 600] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "waits_key.h"
#include "waits_late.h"
#include "waits_message.h"
#include "waits_queue.h"
#include "waits_timer.h"

typedef struct {
    void *GetMessage, *SetTimer;
    unsigned milliseconds, create_file, write_file, close;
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

static void *place(const unsigned char *data, size_t size)
{
    DWORD old;
    void *code = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(code, data, size);
    VirtualProtect(code, size, PAGE_EXECUTE_READ, &old);
    return code;
}

int main(int count, char **arguments)
{
    static Context context;
    unsigned seconds = count > 1 ? strtoul(arguments[1], NULL, 10) : 600;
    context.GetMessage = GetMessageW;
    context.SetTimer = SetTimer;
    context.milliseconds = seconds * 1000;
    context.create_file = number("NtCreateFile");
    context.write_file = number("NtWriteFile");
    context.close = number("NtClose");

    void *timer_code = place(waits_timer, sizeof waits_timer);
    void *queue_code = place(waits_queue, sizeof waits_queue);
    void *message_code = place(waits_message, sizeof waits_message);

    ULARGE_INTEGER due = { .QuadPart = -(LONGLONG)seconds * 10000000 };
    FILETIME when = { due.LowPart, due.HighPart };
    PTP_TIMER timer = CreateThreadpoolTimer((PTP_TIMER_CALLBACK)timer_code, &context, NULL);
    SetThreadpoolTimer(timer, &when, 0, 0);
    HANDLE queued;
    CreateTimerQueueTimer(&queued, NULL, (WAITORTIMERCALLBACK)queue_code, &context, seconds * 1000, 0, WT_EXECUTEDEFAULT);
    DWORD thread_id;
    CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)message_code, &context, 0, &thread_id);

    DWORD key_id;
    CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)place(waits_key, sizeof waits_key), &context, 0, &key_id);

    static CONTEXT prepared; /* aligned to 16 bytes by its type */
    static DWORD old;
    void *late_code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(late_code, waits_late, sizeof waits_late);
    HANDLE own_queue = CreateTimerQueue(), first, changer; /* a queue with a single thread */
    CreateTimerQueueTimer(&first, own_queue, (WAITORTIMERCALLBACK)RtlCaptureContext, &prepared, 0, 0, WT_EXECUTEINTIMERTHREAD);
    Sleep(1000);
    prepared.Rsp -= 8; /* VirtualProtect returns to where the timer thread called us */
    prepared.Rip = (DWORD64)VirtualProtect;
    prepared.Rcx = (DWORD64)late_code;
    prepared.Rdx = 0x1000;
    prepared.R8 = PAGE_EXECUTE_READ;
    prepared.R9 = (DWORD64)&old;
    CreateTimerQueueTimer(&changer, own_queue, (WAITORTIMERCALLBACK)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinue"),
                          &prepared, seconds * 1000, 0, WT_EXECUTEINTIMERTHREAD);
    ULARGE_INTEGER later = { .QuadPart = -(LONGLONG)(seconds + 5) * 10000000 };
    FILETIME then = { later.LowPart, later.HighPart };
    SetThreadpoolTimer(CreateThreadpoolTimer((PTP_TIMER_CALLBACK)late_code, &context, NULL), &then, 0, 0);

    printf("pid %lu, timer %p, queue %p, message %p (thread %lu), key thread %lu, late %p, all due in %u s\nTake the memory image now. Ctrl+C ends the demo.\n",
           GetCurrentProcessId(), timer_code, queue_code, message_code, thread_id, key_id, late_code, seconds);
    fflush(stdout);
    Sleep((seconds - 1) * 1000);
    PostThreadMessageW(key_id, WM_KEYDOWN, 'A', 0x1E0001);
    Sleep(INFINITE);
    return 0;
}
