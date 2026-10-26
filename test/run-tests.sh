#!/usr/bin/env bash
# WE 32100 module test suite: everything that needs no downloaded inputs.
#
#   GHIDRA_INSTALL_DIR=<scratch Ghidra 12.1.x> test/run-tests.sh [workdir] [--real]
#
# 1. the generator reproduces the checked-in SLEIGH
# 2. the spec compiles (.sla well under 16 MB)
# 3. decode differential against MAME unidasm (-arch we32100): every opcode x every descriptor at every
#    operand position, every {type} prefix x descriptor, prefix chains, and random words; and against the
#    asl assembler (an independent encoder that follows the manual's operand rules); every difference is
#    classified by compare.py / asl_compare.py and the run fails on any unexplained one
# 4. every SLEIGH constructor is reached by those corpora
# 5. p-code: hand-computed emulator tests (EmuCheck.java), including deliberately wrong expectations that
#    must be reported
# --real adds step 6: C compiled with GCC 2.95.3 (we32k back end), assembled with asl, analysed, decompiled
#    and compared with MAME (test/real-binaries.sh; downloads pinned sources, see there).
#
# Environment: GHIDRA_INSTALL_DIR (a scratch copy of Ghidra 12.1.x; the module is symlinked into its
# Ghidra/Processors/WE32100), JAVA_HOME (optional), UNIDASM (MAME's unidasm), ASL / P2BIN (macro assembler AS).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
MOD=$(cd "$HERE/.." && pwd)
: "${GHIDRA_INSTALL_DIR:?set GHIDRA_INSTALL_DIR to a scratch Ghidra 12.1.x}"
REAL=0
ARGS=()
for a in "$@"; do if [[ $a == --real ]]; then REAL=1; else ARGS+=("$a"); fi; done
W=$(readlink -m "${ARGS[0]:-${TMPDIR:-/tmp}/we32100-tests}")
mkdir -p "$W"
UNIDASM=${UNIDASM:-$(command -v unidasm || true)}
: "${ASL:=$(command -v asl || echo "$HOME/.cache/ghidra-rare-scratch/tools/asl/bin/asl")}"
: "${P2BIN:=$(command -v p2bin || echo "$HOME/.cache/ghidra-rare-scratch/tools/asl/bin/p2bin")}"
export ASL P2BIN UNIDASM GHIDRA_INSTALL_DIR
fail=0
LANGID=WE32100:BE:32:default

echo "== 1. generator reproduces the checked-in spec"
python3 "$MOD/tools/gen_we32100.py" | cmp - "$MOD/data/languages/WE32100.sinc"

echo "== 2. SLEIGH compiles"
"$GHIDRA_INSTALL_DIR/support/sleigh" "$MOD/data/languages/WE32100.slaspec" 2>&1 | grep -E "^ERROR|^Error" && exit 1 || true
sz=$(stat -c %s "$MOD/data/languages/WE32100.sla")
echo "   WE32100.sla: $sz bytes"
((sz < 16 * 1024 * 1024))
P="$GHIDRA_INSTALL_DIR/Ghidra/Processors/WE32100"
if [[ ! -e $P ]]; then ln -s "$MOD" "$P"; elif [[ $(readlink -f "$P") != "$MOD" ]]; then
	echo "warning: $P exists and is not this module" >&2; fi

if [[ -n $UNIDASM ]]; then
	echo "== 3a. decode differential against MAME unidasm"
	python3 "$HERE/gen_corpus.py" enum "$W/enum.bin" 1
	python3 "$HERE/gen_corpus.py" random "$W/rand.bin" 100000 7
	cat "$W/enum.bin" "$W/rand.bin" > "$W/all.bin"
	python3 "$HERE/mame_dis.py" "$W/all.bin" "$W/mame.txt"
	"$HERE/ghidra-script.sh" raw $LANGID "$W/all.bin" DumpSlots.java "$W/gh.txt" 32
	python3 "$HERE/compare.py" "$W/gh.txt" "$W/mame.txt" "$W/all.bin" --show 8 | tee "$W/compare.txt" || fail=1
else
	echo "== 3a. skipped (no unidasm)"
fi
if [[ -n $ASL && -n $P2BIN ]]; then
	echo "== 3b. decode of asl-assembled instruction forms"
	mkdir -p "$W/asl"
	python3 "$HERE/asl_forms.py" "$W/asl" 5
	BASE_ADDR=0x1000 "$HERE/ghidra-script.sh" raw $LANGID "$W/asl/forms.bin" DumpSlots.java "$W/asl/forms.gh" 64
	python3 "$HERE/asl_compare.py" "$W/asl/forms.gh" "$W/asl/forms.src" || fail=1
else
	echo "== 3b. skipped (no asl)"
fi

echo "== 4. every constructor is reached"
if [[ -f $W/all.bin ]]; then
	cat "$W/all.bin" "$W/asl/forms.bin" > "$W/reach.bin" 2>/dev/null || cp "$W/all.bin" "$W/reach.bin"
	"$HERE/ghidra-script.sh" raw $LANGID "$W/reach.bin" Reach.java "$W/reach.txt" 32
	python3 - "$MOD/data/languages/WE32100.sinc" "$W/reach.txt" <<'PY' || fail=1
import re, sys
lines = open(sys.argv[1]).read().split("\n")
cons = {i + 1 for i, l in enumerate(lines) if re.match(r"^(:|\w+:)", l) and not l.startswith("macro")}
seen = {int(x) for x in open(sys.argv[2]).read().split()}
missing = sorted(cons - seen)
print(f"   constructors reached {len(cons & seen)}/{len(cons)}")
for n in missing[:20]:
    print("   not reached:", n, lines[n - 1][:110])
sys.exit(1 if missing else 0)
PY
fi

echo "== 5. p-code: emulator tests"
mkdir -p "$W/emu"
python3 "$HERE/emu_tests.py" "$W/emu"
BASE_ADDR=0x1000 "$HERE/ghidra-script.sh" raw $LANGID "$W/emu/emu.bin" EmuCheck.java "$W/emu/tests.txt" "$W/emu/out.txt"
echo "   $(tail -1 "$W/emu/out.txt")"
grep -q ", 0 failed" "$W/emu/out.txt" || { grep -v "^PASS" "$W/emu/out.txt" | head -20; fail=1; }

if ((REAL)); then
	echo "== 6. real code (GCC 2.95.3 output)"
	"$HERE/real-binaries.sh" "$W/real" || fail=1
fi

if ((fail)); then echo "FAILED"; exit 1; fi
echo "all tests passed"
