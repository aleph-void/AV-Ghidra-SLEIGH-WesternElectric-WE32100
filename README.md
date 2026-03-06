# WE 32100 Ghidra Processor Module

A Ghidra processor extension for the **AT&T/Western Electric WE 32100** (Bellmac 32) — the 32-bit CISC microprocessor used in AT&T 3B2, 3B5, 3B15, and 3B20 UNIX minicomputers.

## Features

- Complete WE 32100 instruction set
- All 18 addressing modes including expanded operand types
- Correct handling of the WE32100's mixed endianness (big-endian data, little-endian instruction operands)
- P-code semantics for decompiler support
- Coprocessor instruction support (SPOP, SPOPRD, SPOPRS, SPOPWD, SPOPWS, SPOPT2, SPOPS2)
- Proper upward-growing stack convention
- Reset sequence and vector table documentation in pspec

## Addressing Modes

| Mode | Syntax | Description |
|------|--------|-------------|
| 0-3 | `&literal` | Positive literal (0-63) |
| 4 | `$expr` | Word immediate |
| 5 | `$expr` | Halfword immediate |
| 6 | `$expr` | Byte immediate |
| 7 | `expr` | Word absolute |
| 8 | `*offset(%fp)` | FP short offset |
| 9 | `*offset(%ap)` | AP short offset |
| 10 | `offset(%rn)` | FP short offset |
| 11 | `offset(%rn)` | AP short offset |
| 12 | `offset(%rn)` | Word displacement |
| 13 | `*offset(%rn)` | Word displacement deferred |
| 14 | `{type}desc` | Expanded operand type |
| 15 | `%rn` / special | Register / negative literal / absolute deferred / byte/halfword displacement / immediate / etc. |

## Building

Requires a Ghidra installation (12.x tested):

```bash
./build.sh /path/to/ghidra [/path/to/java_home]
```

This compiles the SLEIGH specification and packages a `dist/WE32100.zip` extension.

## Installation

### From pre-built zip

1. Copy `dist/WE32100.zip` to your Ghidra extensions directory:
   - Linux: `~/.config/ghidra/<version>/Extensions/`
   - macOS: `~/Library/Application Support/ghidra/<version>/Extensions/`
   - Windows: `%APPDATA%/ghidra/<version>/Extensions/`
2. Restart Ghidra

### Manual install

1. Run `./build.sh /path/to/ghidra`
2. In Ghidra: File → Install Extensions → Add → select `dist/WE32100.zip`
3. Restart Ghidra

## Usage

1. Import a WE32100 binary (e.g., AT&T 3B2 boot ROM)
2. Select language: **WE32100 → BE → 32 → default**
3. For 3B2 ROMs: the reset sequence reads the PCBP from address 0x80, then loads PSW, PC (entry point), and SP from the PCB structure

## References

- AT&T WE 32100 Microprocessor Information Manual
- [SIMH 3B2 emulator](https://github.com/open-simh/simh/tree/master/3B2) — used as authoritative behavioral reference
- [MAME AT&T 3B2 driver](https://github.com/mamedev/mame/blob/master/src/mame/att/att3b2.cpp) — hardware register definitions

## License

MIT License — see [LICENSE](LICENSE).
