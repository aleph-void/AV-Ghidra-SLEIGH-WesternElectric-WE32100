# Credits: AT&T / Western Electric WE 32100 module

This is a community SLEIGH module that Ghidra-Rare imported, tested and rewrote. The project, its Ghidra
extension structure and the first instruction patterns were written by the author below; Ghidra-Rare's
changes are listed after them.

## Upstream

| | |
|---|---|
| Source | [fletto2/ghidra-we32100](https://github.com/fletto2/ghidra-we32100), commit `075edda` ("Initial release of WE 32100 (Bellmac 32) Ghidra processor module") |
| Ghidra-Rare fork | [aleph-void/AV-Ghidra-SLEIGH-WesternElectric-WE32100](https://github.com/aleph-void/AV-Ghidra-SLEIGH-WesternElectric-WE32100), branch `ghidra-rare` |
| License | MIT (`LICENSE`, unchanged: "Copyright (c) 2026 asmlogic"); the Ghidra-Rare additions are under the same license |
| Original author | fletto2 (GitHub login; git author name `fletto2`, copyright holder and `extension.properties` author `asmlogic`): the original WE 32100 language definition and project |

Ghidra-Rare's changes are separate commits on branch `ghidra-rare` of a fork of the upstream repository, on top
of its history, so the original license and authorship are preserved.

## Other implementations

[mumbel/ghidra_we](https://github.com/mumbel/ghidra_we) (Apache-2.0, author mumbel, with Seth Morabito
`@sethm` in its issues) is an earlier WE32100 SLEIGH module that does not compile; **no code was borrowed from
it**. Its open issues (#2 language name, #4 stack-analysis exception, #7 expanded-operand destinations) were
read as part of the known-limitations check.

References used as black boxes or for facts (nothing copied): the WE 32100 Microprocessor Information Manual
(AT&T, January 1985, read from the Internet Archive copy of the bitsavers scan; not redistributed), the SIMH 3B2
simulator (open-simh/simh `3B2/3b2_cpu.c`, MIT) as a behavioural cross-check, MAME's `unidasm -arch we32100`
(BSD-3-Clause) and the AS macro assembler `asl` (GPL-2.0) as reference tools. The real-code test uses GCC 2.95.3
(GPL-2.0, GNU) and Brad Conte's crypto-algorithms (public domain), fetched at test time and never committed.

## Ghidra-Rare changes

The upstream module modelled every operand as a 32-bit word, approximated the condition codes, left bit
fields, block moves, GATE, CALLPS and RETPS as pcodeops, handled the expanded-operand type prefix by ignoring
it, popped the wrong registers in RET and conditional returns, and had no tests. See `GHIDRA-RARE.md` for the
results.

1. **Instruction set rewritten from a generator** (`tools/gen_we32100.py`, `data/languages/WE32100.sinc`):
   typed operand tables with the {type} prefix persisting to the following operands, destination kinds and
   widths passed through the instruction context, flags per section 3.5 of the manual, full p-code for every
   instruction including bit fields, string and block moves, SAVE/RESTORE, CALL/RET, GATE/RETG, CALLPS/RETPS and
   the normal-exception microsequence (`afce358`).
2. **Compiler and processor specs**: `.cspec` (stack arguments, callee pops, return address in the CALL slot),
   `.pspec` (default context, no default memory block), `.opinion` emptied (no loader knows the machine).
3. **Notes, tests and build files**: `GHIDRA-RARE.md`, `test/` (decode differentials against MAME and asl,
   every-constructor check, emulator suite, real-code run), `build.gradle`, `extension.properties`, README
   corrections.
