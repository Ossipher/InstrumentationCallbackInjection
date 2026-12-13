# Instrumentation Callback Injection 

## What is this?
This tool uses the `ProcessInstrumentationCallback` class (`0x28`) via `NtSetInformationProcess` to hijack a remote process's syscall return path. When the target process returns from a syscall, 
the kernel jumps to our injected assembly, which spawns a thread to execute shellcode, and then resumes normal execution.


`your code ──call──► ntdll stub ──syscall──► kernel ──sysret──► ntdll stub ──ret──► your code `
`                                                                 │`
`                                                          the stub returns normally `
                                                          
`your code ──call──► ntdll stub ──syscall──► kernel ──sysret──► ntdll stub ──jmp──► YOUR ASM`
`                                                                                   │`
`                                                                          your asm runs`
`                                                                                   │`
`                                                                          jmp back to stub`
`                                                                                   │`
`                                                                          stub ──ret──► your code     `                                                              


## Why do we need the `.obj` / Raw Bytes?
You cannot inject a `.cpp` file or a compiled `.exe` into a remote process directly. The kernel expects a raw pointer to executable machine code. 
* We write the trampoline in assembly (`InstrumentationCallback.asm`).
* MASM compiles it to an object file (`.obj`).
* We extract the raw bytes from the `.text` section (`dumpbin /disasm`).
* We paste those bytes into our C++ loader as an `unsigned char` array, patch the placeholders (addresses for shellcode, flag, and `NtCreateThreadEx`) at runtime,
* and write the patched array into the target's memory using `VirtualAllocEx` + `WriteProcessMemory`.

<img width="942" height="197" alt="image" src="https://github.com/user-attachments/assets/4a0c5ddd-9c13-4233-a2c7-0f8044122a4f" />


## Architecture
1. **Flag:** A 1-byte variable in remote memory used as a recursion guard. `0` means execute, `1` means skip.
2. **Trampoline (ASM):** Checks the flag. If `0`, it calls `NtCreateThreadEx` to execute the shellcode. It then restores registers and jumps to `R10` (the original return address).
3. **Shellcode:** Executed in a new thread inside the target process.

<img width="950" height="597" alt="image" src="https://github.com/user-attachments/assets/60831b47-a8e8-40bc-86cb-7ae225e5a0ae" />


## Documentation & Resources (Read These)
*   **x64 Calling Convention:** [Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) – Crucial for understanding the stack alignment (`RSP` 16-byte alignment + shadow space) and why we push arguments in a specific order.
*   **NtCreateThreadEx:** [NtDoc](https://ntdoc.m417z.com/ntcreatethreadex) – Understand the 11 parameters and the `CreateFlags` argument.
*   **Process Instrumentation Callbacks:** [Hooking Nirvana (GitHub)](https://github.com/ionescu007/HookingNirvana) – The original research and C++ implementation by ionescu007.
*   **The "Nirvana" Hook:** [RiskInsight](https://www.riskinsight.com/research/2023/11/27/reach-the-nirvana-hijack-inject-sleep.html) – Explains the kernel-to-user transition and how it's abused for injection.

## ⚠️ Known Issues & Reliability (90% Hits)
This technique is **not 100% reliable**, especially on modern Windows 10/11 builds. tbh i'm done with this technique, you can enhance it however you want
*   **Kernel Version Quirks:** `NtSetInformationProcess` with class `0x28` behaves differently across Windows builds. `Version = 0` works on x64, but some builds silently ignore it or return `STATUS_UNKNOWN_REVISION` (`0xC0000058`).
*   **Target Compatibility:** It may fail on protected processes, PPL processes, or 32-bit/WoW64 processes. 
*   **Timing:** The callback only fires when the target makes a syscall. If the target is idle, it won't trigger.
*   **Stack Alignment:** The most fragile part. If `RSP` is misaligned before `call rax`, the target crashes instantly. The math must be exact (`sub rsp, 20h` for 7 stack arguments).
*   **Antivirus/EDR:** While it bypasses user-mode API hooking, kernel-mode EDRs can still detect the `NtSetInformationProcess` call and the subsequent remote memory allocation.

## Song spent on repeat lol
https://open.spotify.com/track/3ctWOjhZJkxbeXSA5yJFCa?si=c5f3e97210504b0b
