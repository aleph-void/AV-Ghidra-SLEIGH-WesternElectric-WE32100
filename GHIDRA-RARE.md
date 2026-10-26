# Ghidra-Rare notes: AT&T / Western Electric WE 32100

Fork of [fletto2/ghidra-we32100](https://github.com/fletto2/ghidra-we32100) (MIT, see `CREDITS.md`),
rewritten and verified by Ghidra-Rare. Language ID `WE32100:BE:32:default`. The 3B2/3B5/3B15 CPU; the WE 32200
is not covered.

## What it covers

Every instruction of the WE 32100 Microprocessor Information Manual (January 1985): all 16 addressing modes
with the expanded-operand type prefix (`{sbyte}` ... `{uword}`, which stays in force for the operands that
follow, as the manual states), the arithmetic/logic/shift/bit-field/branch/stack set, SAVE/RESTORE, CALL/RET,
the string and block moves, the operating-system instructions (GATE, RETG, CALLPS, RETPS and the
normal-exception microsequence in p-code) and the coprocessor instructions.

Design (see `tools/gen_we32100.py`, which writes `data/languages/WE32100.sinc`): operand tables keyed on the
effective type pass the destination kind, register and type to the zero-length tables `commit` (store) and
`fl_*` (condition codes) through the instruction context, so each opcode is one constructor. C, V, Z, N are
separate registers (the decompiler sees plain comparisons); `%psw` composes and splits them. Registers receive
the full 32-bit result, memory the low 1/2/4 bytes. The `.pspec` sets the default context `et = 5` (see the
comment there). `%pc` in a displacement mode is the address of the instruction.

## How to test

`GHIDRA_INSTALL_DIR=<scratch Ghidra 12.1.x> test/run-tests.sh [workdir] [--real]` (needs MAME's `unidasm`, the
AS macro assembler `asl`/`p2bin`, JDK 21/25; `--real` also downloads GCC 2.95.3 and the crypto-algorithms
sources, pinned by URL and SHA-256, never committed).

## Results

| Area | Result |
|---|---|
| Builds | Specs compile on Ghidra 12.1.3, 12.1.4 and 12.2; `.sla` about 0.3 MB |
| Decode vs MAME `unidasm -arch we32100` | 496,416 structured slots (every opcode x every descriptor at every operand position, every `{type}` prefix x descriptor, prefix chains) + 100,000 random words: 0 unexplained differences. Structured sweep: 279,923 identical text, 28,151 same instruction with documented aliases, 169,220 invalid in both, 17,381 explained (MAME accepts register/literal/immediate/`{type}` operands for coprocessor instructions and the MOVTRW source, the manual and asl require memory), 1,733 explained (the manual allows a `{type}` prefix on the address operand of JMP/MOVAW/MOVTRW, MAME rejects it), 8 explained (MAME decodes undefined 0xa2/0xa3 as PUSHW) |
| Decode vs asl (independent encoder following the manual's operand rules) | 3,416 assembled forms agree; 492 combinations rejected by asl; asl's RET encoding skipped (bug, below) |
| Every constructor reached | 2202/2202 |
| Semantics | 350 hand-computed emulator sequences pass (all addressing modes, extension and truncation, flags of every ALU class including the infinite-precision N/Z/V/C rules, shifts and rotate with the manual's examples, INSF/EXTF with wrap, 14 branch and 14 return conditions against 6 flag settings, CALL/RET/SAVE/RESTORE frames, %psw as source and destination, block/string moves, SWAP, traps/GATE/RETG/CALLPS/RETPS with PCB and gate-table memory laid out as in chapter 4, pcodeop traps); 2 deliberately wrong expectations are reported ("broken expectation detected") |
| Real code | 30 KB of C (AES, DES, Blowfish, RC4, MD2/MD5/SHA-1/SHA-256, Base64, ROT13; public domain) compiled by GCC 2.95.3 for we32k-att-sysv, assembled with asl: 6,348 instructions, 56 functions, 0 bad-instruction/error bookmarks, 56/56 functions decompile, all 6,348 instructions identical to MAME at the same addresses |

## Differences from the upstream module and the reference simulator

The manual was used as the specification; SIMH was a cross-check. Where they disagree the module follows the
manual: N/Z/C/V of arithmetic instructions come from the infinite-precision result (so `addw2` of 0x7fffffff and
1 gives N=0, V=1, `subw2 0x80000000,1` gives N=1, V=1), CMP/TST compare the 32-bit extended values (an
unsigned byte is never negative), BIT/SWAP/PUSHW take N from bit 31, byte/halfword immediates are extended by
the operand type's signedness, ALSW3 keeps the sign bit ("no bits are shifted past the sign bit"), and any
instruction with `%psw` as a source leaves the flags alone while `%psw` as destination loads them from the
result. INSF/EXTF wrap around bit 31 as the manual says.

## Doesn't work (and why)

- **WE 32200**: no manual is publicly available; extra modes/instructions are not decoded.
- **Hardware behaviour as pcodeops**: WAIT, INTACK, CFLUSH, ENBVJMP/DISVJMP (MMU enable), MOVTRW translation, the
  SPOP coprocessor instructions (the MAU is external hardware).
- **Not modelled faults** (policy exceptions that user code never takes, and that would turn every ALU
  instruction into a branch): privilege checks of kernel instructions and registers, stack-bound checks of GATE
  and the exception microsequence, overflow trap when PSW.OE is set, memory/MMU faults, trace traps. The
  integer zero-divide exception is modelled (entry through the gate table, as BPT and EXTOP) but makes `/` and
  `%` noisy in decompiler output (a handler-call branch).
- **Calling convention in the decompiler**: arguments live at `n(%ap)`, where AP is only set by CALL, so
  parameters show up as `in_ap[n]` rather than named parameters (the cspec cannot express an AP-relative
  area); the callee pops its arguments (`extrapop` is unknown).
- **No loader**: Ghidra's COFF loader does not know the WE32K machine types and no freely licensed 3B2 COFF
  binary exists to test one with; import with the Raw Binary loader. No `.dwarf` mapping (GCC 2.95.3 emits
  COFF/stabs, not DWARF).
- DIV/MOD use the SIMH rule (signed only when both operand types are signed).

## Unverified

No real hardware or AT&T-compiled code was available (the 3B2 ROM images and the SCSI driver binaries carry no
license and were not used). The rules above where the manual is the only source (infinite-precision flags,
immediate extension by type, ALS sign preservation, persistence of the type prefix, INSF/EXTF operand types per
mnemonic where asl says 32-bit) are unconfirmed on hardware. The real-code test uses GCC 2.95.3 output, not
AT&T's compiler, so AT&T idioms may exercise paths the suite does not.

## Confirmed reference-tool bugs

MAME `unidasm -arch we32100`: prints 0x06 (SPOPRT) as SPOPRD, 0x07 (SPOPT2) as SPOPD2, 0x60 (RVC) as RVS;
decodes undefined 0xa2/0xa3 as PUSHW; accepts register/literal/immediate/`{type}` operands for coprocessor
operands and the MOVTRW source; rejects a `{type}` prefix on the JMP/MOVAW/MOVTRW address operand. (Its names BNEH/BEH/BCC/RCC/INSW3/EXTW3 for
0x66/0x6e/0x52/0x50/0xc8/0xcc are alias spellings, not bugs.)
`asl` (cpu we32100): assembles `RET` as 0x18 (the manual's opcode table, SIMH and MAME say 0x08).
The manual's page for RET prints 0x18 too, the by-opcode table 0x08.
SIMH `3b2_cpu.c`: sets CMP's N from a width-truncated compare, flags V from an unsigned 64-bit magnitude, leaves
V unchanged after a non-overflowing DIV (differences from the manual, not used).
