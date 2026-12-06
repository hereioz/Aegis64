<div align="center">

# Aegis64

**An x86-64 code virtualizer for Windows PE binaries.**

Mark a block of C++ code with two function calls, run the virtualizer on the compiled `.exe`, and the original instructions are gone from `.text` — replaced by bytecode that only a small embedded NASM interpreter can execute.

[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=flat-square)](#build)
[![Code: C++ / NASM](https://img.shields.io/badge/code-C%2B%2B%20%2F%20NASM-3b82f6?style=flat-square)](#project-structure)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981?style=flat-square)](LICENSE)

</div>

## Table of contents
- [Overview](#overview)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [What it can and cannot protect](#what-it-can-and-cannot-protect)
- [Project structure](#project-structure)
- [Build](#build)
- [Usage](#usage)
- [Opcode reference](#opcode-reference)
- [Disclaimer](#disclaimer)
- [License](#license)

## Overview

Code virtualization is a form of software protection that replaces a chosen region of native code with bytecode for a custom instruction set, and ships an interpreter for that instruction set inside the same binary. A reverse engineer looking at the protected `.exe` sees only the interpreter and an opaque byte stream — not the original algorithm.

Aegis64 does this for x86-64 PE executables on Windows:

- **No source changes beyond two marker calls.** You wrap the sensitive region with `Aegis64_Begin()` / `Aegis64_End()` from the SDK. Everything else happens on the compiled binary.
- **Standalone output.** The protected `.exe` has no runtime dependency on the SDK DLL. The SDK is only used at build time as an anchor for finding the marked region.
- **Stack-based, position-independent VM.** Written in flat NASM (~850 lines), it lives in a new PE section that Windows can load at any address.
- **Custom instruction set.** Lifted opcodes come from a proprietary table (see [Opcode reference](#opcode-reference)) — not a known commercial scheme.

## Quick start

### 1. Mark the block

```cpp
#include "Aegis64SDK.h"

int secret(int a, int b) {
    Aegis64_Begin();
    int r = (a + b) ^ 0x1337;
    r = r * 7;
    Aegis64_End();
    return r;
}
```

### 2. Virtualize the compiled binary

```sh
Aegis64.exe protectme.exe
```

### 3. Ship the output

```text
protectme.exe_protected.exe   <- standalone, no Aegis64SDK.dll needed
```

> [!NOTE]
> `aegis_vm.bin` must sit in the same directory as `Aegis64.exe` when you run it — the virtualizer reads the assembled VM engine from disk at step 1 of its pipeline.

## How it works

Aegis64 is three cooperating components. The diagram below shows them and the artifacts that flow between them.

```mermaid
flowchart TB
    subgraph BuildTime ["Build time (your project)"]
        SRC["Your C++ source<br/>with Aegis64_Begin / Aegis64_End"]
        SDK["Aegis64SDK.dll<br/>(empty marker functions)"]
        TGT["target.exe<br/>(normal compile)"]
        SRC --> TGT
        SDK -.imports.-> TGT
    end

    subgraph Virtualize ["Virtualization (Aegis64.exe)"]
        LIEF["LIEF<br/>parse PE, add section"]
        CAP["Capstone<br/>disassemble x86-64"]
        LIFT["Lifter<br/>(Aegis64.cpp)"]
        VMBIN[/"aegis_vm.bin<br/>(assembled VM)"/]
        LIEF --> LIFT
        CAP --> LIFT
        VMBIN --> LIFT
    end

    subgraph Runtime ["Runtime"]
        OUT["target.exe_protected.exe<br/>with .aegis section"]
        LOOP["VM dispatch loop<br/>fetch, decode, execute"]
        OUT --> LOOP
    end

    TGT --> LIFT
    LIFT --> OUT
```

The three stages are **lift**, **inject**, and **run**.

### Stage 1 — Lift

`Aegis64.exe` opens the target PE with LIEF and scans its Import Address Table for the two SDK entries, `Aegis64_Begin` and `Aegis64_End`. It then disassembles `.text` with Capstone and walks the instruction stream until it finds the two `call` (or `jmp`) instructions whose RIP-relative targets land on those IAT entries. The range of bytes between them is the **virtualization window**.

Every instruction in that window is translated into a sequence of custom opcodes for the Aegis VM. For example, a native `add r9d, eax` becomes:

```
V_PUSH_REG R9    ;  push r9
V_PUSH_REG RAX   ;  push rax
V_ADD32          ;  pop two, add as 32-bit, push result
V_POP_REG R9     ;  store back into r9
```

Jumps inside the window are recorded as **relocations** so their bytecode offsets can be patched once every instruction has been lifted. Jumps that leave the window are translated to `V_EXIT <rva>`, which returns control to native code at the original target. Instructions the lifter cannot translate (unusual opcodes, 8/16-bit math with partial-register flag semantics, indirect jumps) fall back to `V_VMEXIT`, which embeds the original instruction bytes so the VM can temporarily restore host state and run them natively.

### Stage 2 — Inject

Once the bytecode is built, `BuildAegisSection` concatenates:

1. A short trampoline (`lea rsi, [rip + disp32]`) that loads the bytecode pointer into `rsi`.
2. The pre-assembled VM engine from `aegis_vm.bin`.
3. The generated bytecode.

LIEF appends this payload as a new `.aegis` section with characteristics `READ | WRITE | EXECUTE | CODE` (`0xE0000020`). The original virtualization window in `.text` is overwritten: byte 0 becomes `0xE9` (near `jmp`) with a 4-byte displacement to `.aegis`, and the remaining bytes become `0x90` (`nop`) padding. The two marker calls are themselves also `nop`-ed, and `Aegis64SDK.dll` is removed from the imports — so the output has no trace of the SDK.

### Stage 3 — Run

The diagram below shows a single call into a virtualized block.

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Native caller
    participant Text as .text (patched)
    participant VM as .aegis (VM + bytecode)
    participant Host as Native code (fallback)

    Caller->>Text: call secret()
    Text->>VM: jmp into .aegis trampoline
    Note over VM: lea rsi, [bytecode]<br/>push all 16 GPRs + RFLAGS<br/>defeat ASLR by scanning for MZ
    loop fetch, decode, dispatch
        VM->>VM: read opcode, jump via jump_table
        alt V_VMEXIT (unsupported insn)
            VM->>Host: restore regs, run native bytes
            Host-->>VM: resume
        else V_EXIT (branch out of window)
            VM-->>Caller: restore regs, jmp to RVA
        end
    end
```

Control arrives in `.aegis` with the bytecode pointer already in `rsi`. The VM:

1. **Saves host state.** All 16 general-purpose registers and `RFLAGS` are pushed onto the host stack as the VM's **register context**, addressed relative to `rbp`.
2. **Locates the image base.** The entry code walks backward in 64 KiB steps from its own address scanning for the `MZ` DOS signature, so the VM can resolve RVAs without relying on a load address fixed by the linker.
3. **Enters the dispatch loop.** Each iteration reads one byte from `rsi`, indexes into a `jump_table` of 256 entries, and jumps to the matching handler. The VM is **stack-based**: operands are pushed onto the host stack, handlers pop them, and results are pushed back. 64-bit and 32-bit arithmetic have separate opcodes so x86 flag semantics can be reproduced correctly on both widths.
4. **Exits.** `V_EXIT <rva>` and `V_VMEXIT` both restore the saved host context before transferring out — the first jumps to an RVA that resumes the next native instruction, the second runs a short native fragment and resumes the loop.

## What it can and cannot protect

| Designed for | Will crash or refuse to virtualize |
|---|---|
| Proprietary math routines | Windows API / syscalls inside the marked block |
| License checks, key derivation | SEH, exception handling, stack unwinding |
| Small cryptographic kernels | Unsupported x86-64 opcodes |
| Short blocks taking inputs → computing → returning | TLS access, float/SSE/AVX registers |

Virtualized code runs significantly slower than native — that is the trade-off. Only wrap regions whose logic is genuinely worth hiding. Aegis64 targets **Windows x64 PE only**; 32-bit PE, ELF, and Mach-O are out of scope.

## Project structure

```text
Aegis64/
├── Aegis64/
│   ├── Aegis64.cpp         # Lifter + injector (~920 lines)
│   └── Aegis64.sln         # Open to build Aegis64.exe
├── Aegis64SDK/
│   ├── Aegis64SDK.h        # declares Aegis64_Begin / Aegis64_End
│   ├── dllmain.cpp         # empty-body exports (markers only)
│   └── Aegis64SDK.sln      # Open to build Aegis64SDK.{dll,lib}
├── Aegis64_VM/
│   └── aegis_vm.asm        # Stack-based VM, flat NASM (~850 lines)
├── test/
│   └── protectme_1/        # Demo target that exercises the VM
├── assets/                 # README images (hero, pipeline)
├── LICENSE
└── README.md
```

**Suggested reading order** if you want to learn the internals: start with [`Aegis64_VM/aegis_vm.asm`](Aegis64_VM/aegis_vm.asm) to see the opcode handlers and dispatch loop; then [`Aegis64/Aegis64/Aegis64.cpp`](Aegis64/Aegis64/Aegis64.cpp) to see how Capstone disassembly becomes those opcodes; then [`Aegis64SDK/Aegis64SDK/Aegis64SDK.h`](Aegis64SDK/Aegis64SDK/Aegis64SDK.h) for the tiny surface the marker DLL exposes.

## Build

**Prerequisites**
- Visual Studio 2022 with the *Desktop development with C++* workload
- NASM on your `PATH`
- LIEF and Capstone headers and import libraries

```sh
# 1. Assemble the VM into a flat binary.
nasm -f bin Aegis64_VM/aegis_vm.asm -o aegis_vm.bin
```

2. **Build the SDK** — open `Aegis64SDK/Aegis64SDK.sln`, build *Release | x64*. Produces `Aegis64SDK.dll` and `Aegis64SDK.lib`.
3. **Build the virtualizer** — open `Aegis64/Aegis64.sln`. Point the project's Include and Library directories at your LIEF and Capstone installs, build *Release | x64*. Produces `Aegis64.exe`.
4. **Build the demo** — open `test/protectme_1/protectme.sln`, link against `Aegis64SDK.lib`, build *Release | x64*. Place `Aegis64SDK.dll` next to the resulting `protectme.exe`.

Place `aegis_vm.bin` from step 1 next to `Aegis64.exe` (for example in `Aegis64/x64/Release/`).

## Usage

```sh
Aegis64.exe C:\path\to\protectme.exe
```

With no argument, the tool prompts for a filename. The output file is written next to the input as `<input>_protected.exe`. On success you will see a trace of each stage:

```text
 - Aegis64 Virtualizer Engine -

Scanning IAT...
  Found Aegis64_Begin IAT RVA -> 0x...
  Found Aegis64_End IAT RVA -> 0x...

Target code block successfully isolated
Starting Lifting...
All instructions lifted successfully
Setting up Bytecode and VM...
Creating .aegis section...
Protected file (protectme.exe_protected.exe) generated successfully
```

## Opcode reference

The custom instruction set is defined in both the lifter (`enum AegisOpcode` in `Aegis64.cpp`) and the VM's `jump_table`. The groups are:

| Range | Category | Notable opcodes |
|---|---|---|
| `0x00` | Control | `V_NOP` |
| `0x0A`–`0x0F` | Sign/zero extension | `V_MOVZX8/16/32`, `V_MOVSX8/16/32` |
| `0x10`–`0x1D` | Stack and memory | `V_PUSH_REG`, `V_PUSH_IMM`, `V_PUSH_IMM_RVA`, `V_POP_REG`, `V_READ_MEM*`, `V_WRITE_MEM*` |
| `0x20`–`0x28` | 64-bit arithmetic/logic | `V_ADD`, `V_SUB`, `V_XOR`, `V_AND`, `V_OR`, `V_NOT`, `V_MUL`, `V_DIV`, `V_MOD` |
| `0x30`–`0x32` | Shifts | `V_SHL`, `V_SHR`, `V_SAR` |
| `0x40`–`0x43` | Compare/test | `V_CMP`, `V_TEST`, `V_CMP32`, `V_TEST32` |
| `0x50`–`0x51` | Branches (intra-window) | `V_JMP`, `V_JCC` |
| `0x60`–`0x6B` | 32-bit arithmetic/logic | `V_ADD32`, …, `V_CDQ` |
| `0xFC`–`0xFF` | Escapes | `V_CALL_EXT`, `V_CALL_EXT_IND`, `V_VMEXIT`, `V_EXIT` |

`V_PUSH_IMM_RVA` is the ASLR-safe variant of `V_PUSH_IMM`: at runtime it adds the discovered image base to the stored RVA, so RIP-relative references survive relocation.

## Disclaimer

Aegis64 is released for educational purposes and research into low-level software protection. It is not intended to pack, obfuscate, or distribute malicious payloads.

## License

MIT — see [LICENSE](LICENSE). © 2026 Homoud H. Aljudaiby.
