# Thaw: Volatility Plugin Contest 2026

- **Authors:** Jungbin Park, Hyobeen Cho, Hyeonjo Jeong, Minsoo Jung (team ac&L11)
- **Contact:** pjbpjh04171207@gmail.com
- **Code donation:** Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement

## Motivation

Memory forensics finds injected code well. The next question, "what is it going to do?", usually still means dumping the region and reversing it by hand, outside of the process it was made for. Two things get lost on the way: the state of the thread (decrypted configuration, resolved pointers, position in the program) and the address space the code depends on.

Both are in the image. Thaw uses them to continue the thread where it stopped.

The second problem is that frozen code is usually waiting. An implant whose server is down, or that looks for a file that is not there, would just go back to sleep. So Thaw also explores what happens when the answer is the other one.

The third problem is code that has no thread at all. Code left with a timer is only a function pointer in the thread pool until its time comes, so a search through threads misses it. Thaw finds such timers and runs them as well.

## What Thaw adds to Volatility 3

Thaw starts from the saved state of a sleeping thread, follows execution down to individual system calls, including direct ones that bypass the API, and explores what happens when their answers change:

- **Resuming a thread where it stopped,** with its own stack, heap and DLLs
- **Recovery of all user registers** of a waiting thread by unwinding its kernel stack
- **Threads that were not asleep:** a thread that was running when the image was taken continues from the registers of its CPU, if the image is a core dump of VirtualBox. A suspended thread shows what it would do once somebody resumes it
- **Code behind the name of a real file:** programs whose file was deleted before they ran (process ghosting), and programs that were overwritten in memory with other code
- **Hidden timers and other thread pool callbacks:** Thaw finds code that is registered with the thread pool and has no thread. This includes timers that call a system function such as `NtContinue` directly, a pattern known from sleep obfuscation. Timers run in the order they are due, and each one sees what the earlier ones changed.
- **Programs that wait for input:** for a thread in a message loop, what-if branches deliver a timer message, a key press and the order to quit. For a program that watches the clipboard, a branch puts a text there
- **32-bit programs,** including their separate thread pool. They run through the real WoW64 DLLs in the image.
- **System call tracing** with names, arguments, order, and how each call was made
- **What-if exploration** of system call answers from the frozen state
- **A stated basis for every answer**, so that an analyst can separate what the image proves from what the tool assumed

It continues where these plugins that ship with Volatility 3 stop:

| Plugin | What it does | What Thaw adds |
|---|---|---|
| `windows.malware.suspicious_threads` | Finds threads that started in unbacked memory | Continues such threads and shows what they do. Also finds code that waits in the thread pool without a thread |
| `windows.malware.malfind` | Finds suspicious regions | Shows what the code in them does |
| `windows.malware.direct_system_calls`, `indirect_system_calls` | Find such code by pattern | Shows which calls the code makes, with arguments and in order |

## Why it should win

- **Creativity:** Thaw continues a frozen thread from the instruction where it stopped, using only the memory image. Where the code waits for something, Thaw also tries the other answer: the file exists, the server accepts the connection, the clipboard holds a wallet address. It runs timers that have no thread yet in the same way.
- **Usefulness:** One command names the servers, the files with their contents, and the unpacked next stage. In a public intrusion image, Thaw reached the server that the published analysis names, without a hint. In another malware image, it listed 128 host names that the code looks up, 63 of which a text search of the image file does not find.
- **Effort:** Thaw unwinds kernel stacks to recover the registers of waiting threads, runs the real 64-bit and 32-bit Windows DLLs of the image, and handles 116 system calls. It also has its own AVX code, because Unicorn 2.1 runs some of these instructions wrongly without an error.
- **Completeness:** On a Windows 11 desktop, Thaw resumed 737 of the 838 waiting threads of user processes without a crash. It predicted all nine files that our demo programs wrote later, byte for byte. The submission comes with 1,825 tests, the source of the demo programs and the memory image, so these results can be checked.
- **Clear basis:** Each answer is marked as read from the image, assumed, or changed on purpose, so an analyst can tell evidence from a what-if.

## Testing

- 1,825 tests of the engine, the system call models, the stack unwinder and the thread pool search, including hostile input and a check that a branch equals an uninterrupted run
- AVX emulation compared with a real CPU. Unicorn 2.1 executes 128-bit AVX instructions as two-operand SSE without reporting an error, so Thaw intercepts all of them.
- The full plugin on synthetic images for 20 different x64 Windows kernels, each with three variants, one of them a timer without a thread
- **A live Windows 11 machine (build 26300):** `demo/live_check.py` reads the memory of the sleeping demo, lets Thaw predict the hidden half, then creates the file for real. The predicted and the actual result file were identical.
- **A full memory image of Windows 11 (build 26100.1742):** see the next section. Thaw predicted all nine result files of three demo programs correctly, with name, size and content. A scan of all processes took 4 minutes and 25 seconds, and 2 minutes and 27 seconds with `--branches 4`. Most of that time went into the what-if branches of one PowerShell thread. Apart from the demos it reported only PowerShell, and named the .NET runtime, which creates code at run time, as the reason.
- **A program that talks to a server, in a second Windows 11 VM:** Thaw's prediction was saved before the program received its answer, and the real result file matched it byte for byte. See "Network test" below.
- **A public intrusion image with Meterpreter (Windows Server 2012 R2):** without a hint, Thaw resumed the injected thread in `spoolsv.exe` and followed it to the server address and port that published analyses name. See "Public malware case" below.
- **Malware that watches the clipboard:** a what-if branch showed that it replaces the address of a Bitcoin wallet with another one. See "Clipboard malware" below.
- **Five more malware images:** the servers the code contacts, an autostart entry, the command line of a miner, and a log file that is indeed in the file list of the image. See "More malware images" below.
- **Every waiting thread of that desktop, not only the suspicious ones:** of 838 waiting threads in user processes, Thaw resumed 737, with all registers of 735, and did not crash. The other two had been suspended before they first ran, and a part of their registers is unknown. For 99 threads, Windows had moved the kernel stack out of memory; the remaining 2 had no saved user state.

On that desktop image, with Volatility 3 2.28.2:

| Plugin | Result for the demos |
|---|---|
| `windows.malware.suspicious_threads` | Finds the four threads by their start address, but not what they do, and none of the timers |
| `windows.malware.malfind` | Nothing in the demos. The regions were allocated as read-write and made executable later, which their VADs do not show. |
| `windows.malware.direct_system_calls` | Finds the `syscall` instructions of the 64-bit demos, but not which calls are made. Nothing in the 32-bit demo |
| `windows.malware.indirect_system_calls` | Nothing, correctly: the demos make no indirect calls |
| `windows.thaw` | Finds the threads and the timers, names the calls with their arguments, and extracts the second stage and the files they would write |

## Memory sample

Download: [thaw-demo-win11-26100-desktop.elf.xz](https://github.com/ac-L11/volatility3-thaw/releases/download/memory-sample/thaw-demo-win11-26100-desktop.elf.xz)

| | |
|---|---|
| System | Windows 11 Enterprise LTSC Evaluation, build 26100.1742, installed desktop |
| Acquisition | VirtualBox 7.2.12, `VBoxManage debugvm ... dumpvmcore`, 2 GB RAM, 2 CPUs |
| Demos | `demo.exe` (PID 3712), `demo32.exe` (PID 2420, 32-bit), `waits.exe` (PID 2380) |
| Size | 577 MB compressed, 2.1 GB unpacked |
| SHA-256, compressed | `4dc6aae75211277e54771de2dfcb3a05525a9fd678254a4f86f414e355c30a39` |
| SHA-256, unpacked | `2c660f294b5a426704fe757e3bb2d325fcb55ced41c9375b360b821758867120` |

`demo.exe` (source in `demo/`) runs a small position-independent payload in private memory of its own process. The payload sleeps until a file appears. Only then does it unpack a second stage, run it and write a result file. `demo32.exe` does the same as a 32-bit program and sets two timers. `waits.exe` leaves code with timers and in two message loops. The image was taken before any of this had happened, so none of the hidden code had run and no result file existed.

```
vol -p plugins -f thaw-demo-win11-26100-desktop.elf windows.thaw --pid 3712 2420 2380 --dump
```

After taking the image, we let the same machine run on, created the two files that `demo.exe` and `demo32.exe` wait for, and waited nine minutes for the timers. The demos wrote nine files, exactly those that Thaw had predicted from the image:

| Program | File in `C:\ProgramData` | Size | Content |
|---|---|---|---|
| `demo.exe` | `thaw_demo_result.txt` | 29 bytes | `Thaw demo: second stage ran` |
| `demo32.exe` | `thaw_demo32_result.txt` | 28 bytes | `Thaw demo: 32-bit code ran` |
| `demo32.exe` | `thaw_waits_timer32.txt` | 26 bytes | `Thaw demo: timer32 fired` |
| `demo32.exe` | `thaw_waits_queue32.txt` | 26 bytes | `Thaw demo: queue32 fired` |
| `waits.exe` | `thaw_waits_message.txt` | 26 bytes | `Thaw demo: message fired` |
| `waits.exe` | `thaw_waits_key.txt` | 22 bytes | `Thaw demo: key fired` |
| `waits.exe` | `thaw_waits_timer.txt` | 24 bytes | `Thaw demo: timer fired` |
| `waits.exe` | `thaw_waits_queue.txt` | 24 bytes | `Thaw demo: queue fired` |
| `waits.exe` | `thaw_waits_late.txt` | 23 bytes | `Thaw demo: late fired` |

## Network test

The demos above wait for a file or a timer. This test asks whether Thaw can also follow code whose next stage comes from a server.

**The program.** We wrote `net_demo.exe` for this test. It runs a small payload in private memory of its own process. The payload connects to `127.0.0.1:4444`. If nobody answers, it sleeps for 60 seconds and tries again. If a server answers, it receives a second stage, makes it executable and runs it. The second stage only writes one text file.

**The order of events** (29 December 2026, Korean time):

1. In a Hyper-V VM with Windows 11 Enterprise Evaluation (build 26300.10251, 4 GB RAM), `net_demo.exe` ran without a server. During its 60-second sleep we saved the state of the whole VM and converted it to a raw image with PCILeech 4.20.
2. We searched the image for the second stage, its message and the name of the result file. None of them was in it. Neither the server nor the reply had been copied to the VM.
3. We gave Thaw the image and, separately, the bytes the server would send (`--reply reply.bin`). It resumed the sleeping thread and predicted the connection to `127.0.0.1:4444`, the download and start of the second stage, and 49 bytes written to `C:\ProgramData\thaw_net_result.txt`. The prediction was saved at 03:09.
   ```
   vol -q -p plugins -f thaw-net.raw -o out windows.thaw --pid 2344 --reply reply.bin --dump > prediction.txt
   ```

4. Only then did we copy the server into the VM and let the program go on. It wrote the real file at 03:18.
5. `fc /b` found no difference between the predicted and the real file, and their SHA-256 was the same: `95dbfab67e0fbac2e7e5cc102503024d69cd26480d4eff3b6c40c0658607f6fd`.

The rows of the prediction that matter (shortened):

| Trace | Call | Detail | Result | Basis |
|---|---|---|---|---|
| base | resume | waiting in `NtDelayExecution`, all registers recovered | | |
| base | `NtDeviceIoControlFile` | connect to `127.0.0.1:4444` (3 times) | CONNECTION_REFUSED | assumed |
| 2 | what-if | host accepts | 17 new | forced |
| 2 | `NtDeviceIoControlFile` | receives 4 bytes, then 205 bytes | SUCCESS | supplied |
| 2 | `NtProtectVirtualMemory` | second stage becomes executable | SUCCESS | image |
| 2 | `CreateFileA` | `C:\ProgramData\thaw_net_result.txt`, called by the second stage | 0 (cut short) | assumed |
| 2 | `NtWriteFile` | 49 bytes | SUCCESS | assumed |
| 2 | artifact | `Thaw net demo: second stage from the server ran` | | |

The path is the argument of the `CreateFileA` call just before the write. The prediction was made with Volatility 3 2.28.2.

This image is not part of the submission, because it holds the full memory of the VM, which may include account credentials. The sample above can be downloaded and checked.

## Public malware case

The tests above use our own programs. This one uses an image that others made and analysed: the domain controller of [DFIR Madness Case 001, "The Stolen Szechuan Sauce"](https://dfirmadness.com/the-stolen-szechuan-sauce/) (Windows Server 2012 R2, build 9600). The malware in this public training case is Meterpreter, which real attackers use as well.

We compared the result with what [published](https://dfirmadness.com/answers-to-szechuan-case-001/) [analyses](https://nathan-out.github.io/write-up/cyberdefenders-digital-forensics-szechuan-sauce) say. Thaw ran on all processes, without a PID:

```
vol -q -p plugins -f citadeldc01.mem windows.thaw
```

It took about 20 seconds. The code calls `gethostbyname` with a dotted address, and a page of `ws2_32.dll` that this needs is not in the image. Such a lookup needs no server, so Thaw builds its documented result from the argument and marks it `assumed`.

| Question | Published analyses | Thaw |
|---|---|---|
| Which process? | `spoolsv.exe`, PID 3724, after a migration from `coreupdater.exe` | Resumes one thread in PID 3724 (TID 2508), all registers recovered. The only other threads it lists are in two .NET processes, and it names `clr.dll` as the reason. |
| Where is the code? | Three executable regions, one of them `0x4afc070000`-`0x4afc0a8fff` | The thread waits in a socket call made from `0x4afc07ad5a`, inside that region |
| Which server? | `203.78.103.109`, port 443 | `NtDeviceIoControlFile`, connect to `203.78.103.109:443` |

What the thread would do next, if its connection turns out to be closed (basis `assumed`):

1. `recv` on the existing socket returns 0 bytes.
2. It starts another thread at `0x4afc07cd78`, in the same region.
3. It releases its encryption key (`CryptDestroyKey`, `CryptReleaseContext`).
4. It calls `WSAStartup`, creates a TCP socket and connects to `203.78.103.109:443`. If that is refused, it sleeps for 10 seconds and tries again, until Thaw stops the loop.

`windows.malware.suspicious_threads` finds the same thread. Thaw adds what it does next, with which server, and in which order.

The image is not part of this submission. It can be downloaded from the page above (`DC01-memory.zip`, MD5 `64a4e2cb47138084a5c2878066b2d7b1`; unpacked SHA-256 `8079a7459b1739caf7d4fbf6dde5eb0ae7a9d24dbde657debf4d5202c8dc6b62`). The run used Volatility 3 2.28.2. Credit for the case goes to DFIR Madness and its authors.

## Clipboard malware

The sample (SHA-256 `379d108f6d40eef6a248e1e3c1dd2e88094cc4506e603195b55814de865e6e5e`) unpacks several programs and puts code into `explorer.exe`. We ran it in a Windows 11 VM without a network (build 26100.1742) and took an image after 180 seconds.

Without a hint, Thaw found thread 5724 of `explorer.exe` in memory that no file backs. The image does not tell what is in the clipboard, so Thaw first assumes that it is empty. Then the thread does little: it opens the clipboard, finds nothing, sleeps for 920 ms and starts again. The clipboard is one of the questions that Thaw asks, so a branch puts the address of a Bitcoin wallet there, the example from the Bitcoin Wiki (rows shortened):

| Trace | Call | Detail | Result | Basis |
|---|---|---|---|---|
| base | `GetClipboardData` | `CF_TEXT` (4 times) | 0 (the clipboard is empty) | assumed |
| base | stop | loop: same call 4 times | | |
| 1 | what-if | clipboard holds a wallet address | 16 new | forced |
| 1 | `NtUserEmptyClipboard` | | 1 | assumed |
| 1 | `NtUserSetClipboardData` | `CF_TEXT`, `13Mg2oV675FajBT8qNtjY2cPVTK82ZAyA5` | 1 | assumed |

The code replaced the address with one of its own. Whoever copies an address to pay somebody would then paste that of the attacker. That there was an address in the clipboard is what the branch assumes, and its basis says so. What happens to it comes from the code in the image.

The image is not part of this submission, because it contains working malware.

## More malware images

These are five of the other malware images that we tested. All were taken from a Windows 11 VM (build 26100.1742) without a network. Thaw ran on each whole image with its default options.

| Sample | Threads that Thaw continued | What Thaw showed |
|---|---|---|
| `0525600f` | 12: in the sample and in five service programs | It looks up 128 host names. 63 of them do not turn up in a text search of the image file (ASCII and UTF-16) |
| `4249af3e` | 1: in `WinComboExt.exe` | It looks up `dizinturk[.]com`, `hzxzwh[.]com` and `jualkeju[.]com` in turn. In a what-if branch where the name is found, it connects to port 5183 |
| `1adc271a` | 1: in a program that poses as `googleupdater.exe` | In a what-if branch, the command line of a miner: `--algorithm pearlhash --pool prl[.]kryptex[.]network:7048` |
| `1d448335` | 4: three in the sample and one in `notepad.exe` | It connects to `156[.]253[.]68[.]236:1005`. In a what-if branch, it registers itself under the autostart key `Run` as `Yqcowky` |
| `1a403d2e` | 17: 14 in `svchost.exe` and three in `msiexec.exe` | It writes a log to `C:\ProgramData\SxS\bug.log`. `windows.filescan` lists this very file in the image |

For these processes of the first three images, `windows.malware.malfind` (Volatility 3 2.28.2) lists nothing.

These images hold live malware, so they are not part of the submission. SHA-256 of the samples:

```
0525600fd71656e06abc9a3f4ceb6338b120ef9de3edf32049714f6bd83402d4
4249af3e97272e1facb33c9dd700adceaa518656946d9056ebb1277364b9363a
1adc271a4c5ea6295364b0689fbb6ac3b82c417ebc1827e4e5a285209da95e16
1d448335a3b897166b49488a43f72689a054cd464ad5b5b148d57454d0515f50
1a403d2e62daf7a992efba0a8fd2f90f97ed2e822442ba11cb33e8445c5e4219
```

## Code that waits for a server

A memory image does not contain what a server has not sent yet, and Thaw never contacts one. For code that talks to a command-and-control server, this means:

- **From the image alone**, Thaw can show which address the code connects to, and what-if branches show what it does if the host accepts.
- **With the server's answer**, given as a file with `--reply`, Thaw continues through the received data: how the code unpacks it, whether it runs it, and what that stage does. Received data is marked `supplied`.

The analyst has to obtain the answer separately, for example from a packet capture of the incident or by letting the sample connect in an isolated VM. The file holds the raw bytes that the socket delivers, and every connection gets the same bytes.
