# WE 32100 Ghidra Processor Module

A Ghidra processor extension for the **AT&T/Western Electric WE 32100** (Bellmac 32) — the 32-bit CISC microprocessor used in AT&T 3B2, 3B5, 3B15, and 3B20 UNIX minicomputers.

## Features

- Complete WE 32100 instruction set with p-code (rewritten and verified by Ghidra-Rare, see
  [GHIDRA-RARE.md](GHIDRA-RARE.md))
- All addressing modes, including the expanded-operand type prefix `{sbyte}`, `{uhalf}`, ... which stays in
  force for the operands that follow it, as the manual says
- Registers always receive the full 32-bit result, memory only the low byte/halfword/word; big-endian data with
  little-endian operand bytes in the instruction stream
- Condition codes C, V, Z, N as separate registers (the decompiler sees plain comparisons); `%psw` composes and
  splits them
- Bit fields (with wrap-around), string and block moves, SAVE/RESTORE, CALL/RET, GATE/RETG, CALLPS/RETPS and
  the normal-exception microsequence in p-code
- Coprocessor instructions (SPOP*) as pcodeops (the MAU is external hardware)
- Stack grows upward; the CALL/RET argument-pointer protocol is modelled
- Reset sequence and vector table documentation in the pspec

## Addressing Modes

The mode is the high nibble of the operand descriptor, the register the low nibble (Information Manual,
table 3-2). Immediates and displacements are little-endian in the instruction stream.

| Mode | Syntax | Description |
|------|--------|-------------|
| 0-3 | `&lit` | Positive literal (0-63) |
| 4 | `%rn` | Register (reg 15: word immediate `&imm32`) |
| 5 | `(%rn)` | Register deferred (reg 15: halfword immediate `&imm16`) |
| 6 | `n(%fp)` | FP short offset 0-14 (reg 15: byte immediate `&imm8`) |
| 7 | `n(%ap)` | AP short offset 0-14 (reg 15: absolute `$addr`) |
| 8 / 9 | `disp(%rn)` / `*disp(%rn)` | Word displacement / deferred |
| 10 / 11 | `disp(%rn)` / `*disp(%rn)` | Halfword displacement / deferred |
| 12 / 13 | `disp(%rn)` / `*disp(%rn)` | Byte displacement / deferred (`%pc` base = address of the instruction) |
| 14 | `{type}opnd` | Expanded-operand type (reg 15: absolute deferred `*$addr`) |
| 15 | `&lit` | Negative literal (-16 to -1) |

## Building

Prebuilt zips for Ghidra 12.1.3, 12.1.4 and 12.2 are on the fork's Releases page. To build yourself, with a
Ghidra install directory and Gradle: `GHIDRA_INSTALL_DIR=/path/to/ghidra gradle buildExtension` (the zip
appears in `dist/`). `build.sh` (upstream's script) still compiles the SLEIGH and zips the data files.
`data/languages/WE32100.sinc` is generated: edit `tools/gen_we32100.py` and run it
(`tools/gen_we32100.py > data/languages/WE32100.sinc`).

## Installation

In Ghidra: File -> Install Extensions -> Add -> select the zip, then restart Ghidra. (Or copy the unpacked
extension under `Ghidra/Processors/WE32100`.)

## Usage

1. Import the binary with the Raw Binary loader (Ghidra's COFF loader does not know the WE32K machine types)
2. Select language: **WE32100 → BE → 32 → default**
3. For 3B2 ROMs: the reset sequence reads the PCBP from address 0x80, then loads PSW, PC (entry point), and SP from the PCB structure

## Known limitations of the upstream module

Checked by Ghidra-Rare (the upstream repository has no issues of its own; the open issues of
mumbel/ghidra_we, which it descends from, and the TODO-like comments of the source were collected too).

| Limitation | Status |
|---|---|
| Condition codes "approximated" (C and V cleared by add/sub/cmp) | Fixed: full flag rules of manual section 3.5 |
| Byte/halfword operands treated as words (no truncation, no extension by type) | Fixed |
| `{type}` expanded operands ignored for destinations (mumbel #7: value never written) | Fixed: destination type and width honoured, prefix persists as in the manual |
| INSF / EXTF, MOVBLW, STRCPY, STREND, GATE, CALLPS, RETPS were pcodeops, RETG "simplified" | Fixed: p-code |
| RET / conditional returns restored the wrong registers | Fixed |
| SAVE / RESTORE "simplified" | Fixed |
| Decompiler/stack analysis exception in constant propagation (mumbel #4) | Not reproducible: the 6,348 real instructions of the test suite analyse and decompile without errors |
| Calling convention: arguments in r0-r2 | Fixed: stack arguments (AP-relative), result in r0 |
| WE32200 not supported | Remaining: no processor manual is publicly available for it (the WE 32100 manual is) |
| No COFF loader for 3B2 binaries | Remaining: no freely licensed 3B2 COFF binaries to test one with; use Raw Binary |
| Stale README (addressing-mode table, "complete instruction set" claim, usage) | Corrected above |

## References

- AT&T WE 32100 Microprocessor Information Manual
- [SIMH 3B2 emulator](https://github.com/open-simh/simh/tree/master/3B2) — used as authoritative behavioral reference
- [MAME AT&T 3B2 driver](https://github.com/mamedev/mame/blob/master/src/mame/att/att3b2.cpp) — hardware register definitions

## License

MIT License — see [LICENSE](LICENSE).

## Ghidra-Rare

This fork's additions (rewritten instruction set, tests, build files) are described in
[GHIDRA-RARE.md](GHIDRA-RARE.md) and [CREDITS.md](CREDITS.md). Prebuilt zips: the fork's Releases page.
