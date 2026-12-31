/* 32-bit demo host: runs code in private memory of its own process.  One thread waits for a
 * file like in demo.c, and two timers wait in the thread pool like in waits.c.
 *
 * usage: demo32.exe [seconds until the timers fire, default 600] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "payload32.h"
#include "waits_queue32.h"
#include "waits_timer32.h"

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
    unsigned seconds = count > 1 ? strtoul(arguments[1], NULL, 10) : 600;
    static void *context[5];
    DWORD thread_id;
    context[0] = GetFileAttributesW;
    context[1] = Sleep;
    context[2] = CreateFileW;
    context[3] = WriteFile;
    context[4] = CloseHandle;
    void *code = place(payload32, sizeof payload32);
    HANDLE thread = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)code, context, 0, &thread_id);
    void *timer_code = place(waits_timer32, sizeof waits_timer32);
    void *queue_code = place(waits_queue32, sizeof waits_queue32);
    ULARGE_INTEGER due = { .QuadPart = -(LONGLONG)seconds * 10000000 };
    FILETIME when = { due.LowPart, due.HighPart };
    SetThreadpoolTimer(CreateThreadpoolTimer((PTP_TIMER_CALLBACK)timer_code, context, NULL), &when, 0, 0);
    HANDLE queued;
    CreateTimerQueueTimer(&queued, NULL, (WAITORTIMERCALLBACK)queue_code, context, seconds * 1000, 0, WT_EXECUTEDEFAULT);

    printf("pid %lu, thread %lu, 32-bit code at %p, timer %p, queue %p, due in %u s\nTake the memory image now. Ctrl+C ends the demo.\n",
           GetCurrentProcessId(), thread_id, code, timer_code, queue_code, seconds);
    fflush(stdout);
    WaitForSingleObject(thread, INFINITE);
    return 0;
}
