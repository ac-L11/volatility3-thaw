# Thaw

**Thaw resumes code that was frozen in a Windows memory image and shows what it would do next.**

A memory image is a single moment. Injected code is often asleep in it, waiting for a file, a registry key or a server. `malfind` shows where such code is. Thaw picks up its thread, continues it in an emulator and records its library and system calls. It then goes back to each question the image cannot answer ("does this file exist?", "does the host accept?"), flips the answer and shows the behaviour that was hidden behind it.

```
TID   Trace  Type      Call                     Origin  Target                      Detail                         Result                 Basis
5000  base   start     resume                   -       ntdll.dll+0x11d4            waiting in NtDelayExecution, called from 0x1f00d9, all registers recovered
5000  base   syscall   NtOpenFile               direct  \??\C:\...\thaw_demo_go.txt open (4 times)                 OBJECT_NAME_NOT_FOUND  assumed
5000  base   syscall   NtDelayExecution         ntdll   -                           30000 ms (skipped) (3 times)   SUCCESS                image
5000  base   stop      loop: same call 4 times
5000  1      what-if   NtOpenFile               -       \??\C:\...\thaw_demo_go.txt file exists (asked by base)    8 new                  forced
5000  1      syscall   NtAllocateVirtualMemory  direct  self                        size=0x1000 RW-                SUCCESS                image
5000  1      syscall   NtProtectVirtualMemory   direct  self                        0x30000000000 -> R-X           SUCCESS                image
5000  1      syscall   NtWriteFile              direct  \??\C:\...\result.txt       length=0x1d                    SUCCESS                assumed
5000  1      artifact  file                     -       \??\C:\...\result.txt       29 bytes: Thaw demo: second stage ran..
```

(Shortened output of the included synthetic sample.)

## Install and run

Needs Volatility 3 (2.22 or later), Python 3.9+ and an image of 64-bit Windows. 32-bit programs in it are supported as well.

```
pip install -r requirements.txt
vol -p plugins -f memory.raw windows.thaw
mkdir out
vol -p plugins -f memory.raw -o out windows.thaw --pid 4320 --dump
```

| Option | Meaning |
|---|---|
| `--pid`, `--tid` | Limit the search. With `--tid`, the thread is traced even if nothing about it is suspicious. If a thread cannot be run, a warning says why; without these options, only the number of such threads is shown. With `--pid`, a warning also says if there are only threads that nothing is suspicious about, or none that could run a program. |
| `--dump` | Save unpacked code and every buffer the code tried to write or send. |
| `--branches N` | Number of what-if branches per thread (default 12, 0 turns them off). With `--branches 4`, a scan of a whole image takes about half the time. |
| `--depth N` | How many answers one branch may flip in a row (default 3). |
| `--fresh` | Run threads from their start address instead of resuming them. |
| `--entry ADDRESS` | Start at this (decimal) address, borrowing a thread of the single `--pid`. |
| `--reply FILE` | Bytes a server sends. Every connection gets them from the start, then it is closed. Use it to see what the code does with a known answer. |
| `--budget N` | Basic blocks to execute per trace (default 3000000). If a trace ends with `instruction budget used up`, a larger number lets it go on. |
| `--all-events` | List every event, without merging repeats or hiding known behaviour. Use it to look into a what-if row that says `nothing new`. |
| `--symbols-only` | Only download the symbols this image needs, for a later run without a network. |

Try the sample. Volatility downloads the kernel symbols on first use:

```
xz -dk samples/synthetic-demo.raw.xz
vol -p plugins -f samples/synthetic-demo.raw windows.thaw
```

Its `ntdll` is a small stand-in without symbols, so a warning says that thread pool callbacks are not searched. The Windows 11 image below has some.

A memory image of a real Windows 11 is available as a [release download](https://github.com/ac-L11/volatility3-thaw/releases/download/memory-sample/thaw-demo-win11-26100-desktop.elf.xz) (577 MB, unpack it with `xz -d` or 7-Zip). `SUBMISSION.md` describes it.

```
vol -p plugins -f thaw-demo-win11-26100-desktop.elf windows.thaw --pid 3712 2420 2380
```

## Reading the output

**Threads.** Thaw selects threads that start in, run in, wait in, or will return to executable memory that no file backs. Current page permissions count, so memory that became executable after its allocation is found as well. The detail column names three special cases:

- **Deleted file:** a program or DLL whose file was deleted through the handle it was mapped from (process ghosting). The column says `code from a deleted file` and the name of the file.
- **Changed code:** a program or DLL that was changed after it was loaded, for example by a packer that unpacks over its own file. The address has to be on a page that Windows copied for this process because something wrote to it. One such executable page is enough for the program itself, a DLL must have at least 16. The column then says for example `csrss.exe was changed in memory (2193 executable pages)`. Who changed it, and when, is not in the image. Programs that their vendor has packed match too.
- **JIT compilers** such as .NET and browsers also match. The column names the compiler.

**Thread pool callbacks.** Code can also leave a function with the thread pool, for example on a timer, and have no thread at all until its time comes. Thaw finds registered timers, waits, work items, I/O and ALPC callbacks (also those of `CreateTimerQueueTimer` and `RegisterWaitForSingleObject`) that point to such memory, to private memory that is not executable yet, or straight to a system function such as `NtContinue`.

It runs them as if their moment had come, timers in the order they are due, so that a later one sees what an earlier one changed. They have TID 0, and the detail column says when a timer is due. The separate thread pool of 32-bit programs is searched as well. This needs the symbols of `ntdll`, which Volatility downloads like those of the kernel.

**Origin** tells how a system call was made:

- `ntdll`, `win32u`: through the regular stub
- `direct`: by a `syscall` instruction outside of those stubs
- `indirect`: by jumping into the middle of a stub, or by using a stub with a foreign number

**Basis** tells how far to trust an answer, and everything that follows from it:

- `image`: follows from the image alone, for example memory calls or the process list
- `assumed`: depends on a world that is not in the image. Files, keys and hosts are missing; anything the code creates itself works.
- `supplied`: data from the file given with `--reply`
- `forced`: flipped by a what-if branch, or placeholder data that belongs to one
- `unmodelled`: Thaw has no model for the call and lets it fail

**First and last row.** A trace starts with `resume`, with `start` if the thread is run from its start address, or with the kind of callback, for example `timer callback`. It says `crashed` for a thread that was about to end because of an error. That one is not run; the row names the instruction, the exception and, for an access violation, the address. A row of type `stop` says why the trace ended:

- `loop`: the same call came for the fourth time without anything new in between. This is how code that waits for something normally ends.
- `event limit reached`: 400 calls that Thaw answers, or 20,000 together with those to library functions. To map a section and to take that view away again does not count, because programs go through shared lists that way.
- `time limit reached`: 20 seconds. Where such a trace ends depends on how fast the computer is.
- `instruction budget used up`: see `--budget`.
- `memory limit reached`: 32 MB that the code has touched.
- Anything else names what the code did or needed, for example `thread exited`, or a page that is not in the image.

A row of type `clock` says that code only read the clock until a certain time, and how much of that wait Thaw skipped.

**What-if branches** flip one answer each. The main questions:

| Question | The other answer |
|---|---|
| Does this file exist? | It does, with 64 bytes of `A` in it |
| Does this registry key exist? What is in this value? | The key exists, a value is the number 1 |
| Does this mutex, event or semaphore exist? | It does |
| Is there anything on this drive? | One file with a made-up name, such as `made-up.exe` |
| Does the host accept, does it answer? | Yes. The data is a placeholder, or the file given with `--reply` |
| Does a client connect to this socket? | Yes, from an address that is reserved for documentation |
| Does anybody know this host name? | Yes, with an address that is reserved for documentation (192.0.2.x) |
| Does the other end of a pipe write something? | 64 bytes of `A`, or the pipe is closed |
| Is there a message for this thread? | A timer message, a key press (the letter A), or the order to quit |
| Is there a text in the clipboard? | A Bitcoin address, because programs that replace addresses leave any other text alone |
| Has that thread or process ended? | It has, with exit code 0 |
| Does something end this wait before its time is up? | Yes, the object is signaled |
| Is a key pressed? Is a debugger attached? Can another program be started? | Yes |

> **A trace is not evidence that something happened.** It shows what the code in the image would do, given the stated answers. What-if branches show capability, not history.

## How it works

1. **Registers.** The trap frame holds the user's `rip`, `rsp`, `rbx`, `rbp`, `rsi` and `rdi`. It lacks `r12`-`r15` and `xmm6`-`xmm15`, which kernel functions save on the kernel stack only when they need them. Thaw unwinds the kernel stack with the `.pdata` of the kernel, win32k and other drivers down to `KiSystemServiceCopyEnd`, and accepts the result only if two values that are known independently come out right. If that fails, it says so, and a trace that depends on such a register stops and names it. Three kinds of threads need more:
   - **Interrupted** in its own code, for example because a page had to be read from the disk: the thread came into the kernel without a system call. The unwind has to end exactly at the `rip` and `rsp` of the trap frame, and only the upper halves of `ymm0`-`ymm15` stay unknown.
   - **Suspended:** the thread waits once more inside the kernel, and Windows no longer points to its trap frame. The frame is still at the bottom of the kernel stack, so Thaw reads it there and adds `suspended` to the detail column. The trace shows what the thread would do once it is resumed.
   - **Running** when the image was taken: the registers were on a CPU. Core dumps of VirtualBox (`VBoxManage debugvm VM dumpvmcore`) contain them. Thaw uses them if the CPU was in user mode and its `cr3` and `gs` base show that it ran this thread. If the CPU was in the middle of a system call of the thread, Thaw unwinds the kernel stack from there. Otherwise such a thread can only be run from its start address, and the detail column says so.
2. **Memory** is loaded into Unicorn page by page on first access. Pages that left the process are read where Windows would find them again: through the page table entries that all processes mapping the file share. A page the process had changed is never replaced this way. In an image of a running computer, such an entry can be out of date: if the kernel's own records do not confirm that a page still belongs to it, Thaw does not use the page. Nor does it use one that Windows was still reading from the disk. Read-only DLL pages that are not found there are taken from other processes that map the same file.
3. **System calls** are named with the numbers in the image's own `ntdll` and `win32u`, so no table per Windows build is needed. Numbers of hooked or missing stubs are inferred from the stub order, provided all intact stubs agree with it.
4. **DLL code runs for real**, straight from the image. If a library call cannot be followed because a page is missing, it usually returns 0 and is marked `cut short`. A 32-bit function also removes its arguments from the stack. Thaw reads in its code how many bytes that are, or takes the number from a list of well-known functions. If neither tells, the trace ends there: with a wrong stack, all that follows would be made up. A few functions ask somebody who is not running, so Thaw answers for them, and the result column says so:
   - **Host names** (`getaddrinfo`, `GetAddrInfoW`, `gethostbyname`, `DnsQuery_*`): a dotted address is converted, a name that only a server can know is not found. A 64-bit thread that was already inside such a function goes back to its start, if the image shows for certain how the function was called.
   - **The clipboard** starts empty. What the program puts there is shown, up to 100 characters, and comes back when it reads the clipboard again.
   - **The user name** comes from the environment of the program if the code of `GetUserName` cannot be followed.
   - **`OutputDebugString`** returns as if no debugger were attached. If a 64-bit program has vectored exception handlers, which would see the message first, the real function runs and calls them.
5. **32-bit programs** run through the real WoW64 DLLs in the image. The emulator switches between 32-bit and 64-bit code like the CPU does, so no second set of system call models is needed.
6. **The state of the system** comes from the image where it is there: what the open handles of the program stand for, requests that were under way, drives, and what the kernel knew about threads and processes. The call a thread was waiting in is assumed to succeed. If it was to bring data, the trace ends and names it, because that data is not in the image. Thaw never contacts a server; what one would have sent can be given with `--reply`, for example from a packet capture. `SUBMISSION.md` explains how.
7. **What-if branches** start from a snapshot taken at the system call: changed pages, registers and modelled state. Branches that reveal something new are followed first. Apart from traces that reach the time limit, runs are deterministic, because clock and random numbers do not come from the computer that runs Thaw: a branch gives exactly the events of an uninterrupted run with the same answers.

## Tests

```
pip install pytest pefile ziglang      # and nasm
python demo/build.py
THAW_ISF=/path/to/ntkrnlmp/tables python -m pytest tests
```

`THAW_ISF` is a folder with symbol tables (`*.json.xz`) of x64 kernels of Windows 10 or later, for example some of [these](https://github.com/JPCERTCC/Windows-Symbol-Tables). Without it, the tests that need a kernel are skipped.

- **AVX** results are compared with the host CPU.
- **Unwinding** is checked on code from a real compiler at four optimisation levels.
- **A real image** of Windows 11 build 26100 is described in `SUBMISSION.md`, with the comparison between prediction and reality.
- **The plugin** runs under the real `vol` command on synthetic images. Their kernel structures follow public symbol tables of real Windows kernels.

To compare a prediction with reality, run this on 64-bit Windows. It needs no admin rights and touches only the demo's own process:

```
python demo\live_check.py
```

It runs the engine with the machine's own DLLs.

## Layout

| Path | Content |
|---|---|
| `plugins/windows/thaw.py` | The Volatility plugin: threads, registers, output |
| `plugins/windows/thawcore/` | The engine, independent of Volatility |
| `demo/` | Harmless programs to take your own memory image of: `demo.exe` sleeps, `demo32.exe` does the same as a 32-bit program and sets two timers, `waits.exe` waits with timers and message loops |
| `samples/` | Synthetic sample image |
| `tests/` | Test suite and image builder |

Unicorn is a separate dependency under GPLv2 and is not part of this package.
