#!/usr/bin/env bash
# Real-code run: compile public-domain C with GCC 2.95.3 (--target=we32k-att-sysv: the last GCC with a WE32K
# back end), assemble with asl, import the image headless, create the functions, decompile them and compare
# every disassembled instruction with MAME's unidasm.
#   test/real-binaries.sh <workdir>
# Downloads (pinned URL + SHA-256, never committed): gcc-core-2.95.3.tar.gz (GNU), and the B. Conte crypto
# algorithms (public domain).  cc1 and cccp are built from the GCC source with a small host patch (below).
# Needs: a C compiler, make, asl + p2bin (macro assembler AS), unidasm, GHIDRA_INSTALL_DIR with this module.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(readlink -m "${1:?workdir}")
mkdir -p "$W/dl" "$W/cry" "$W/real"
: "${ASL:=$(command -v asl || echo "$HOME/.cache/ghidra-rare-scratch/tools/asl/bin/asl")}"
: "${P2BIN:=$(command -v p2bin || echo "$HOME/.cache/ghidra-rare-scratch/tools/asl/bin/p2bin")}"
GCC_SHA=56811ee60990b4660d54c2a66f5e0253a487e330ee53b499d8a565882ff16ef7
CA_COMMIT=cfbde48414baacf51fc7c74f275190881f037d32

if [[ ! -f $W/dl/gcc-core-2.95.3.tar.gz ]]; then
	curl -sSL -o "$W/dl/gcc-core-2.95.3.tar.gz" https://ftp.gnu.org/gnu/gcc/gcc-2.95.3/gcc-core-2.95.3.tar.gz
fi
echo "$GCC_SHA  $W/dl/gcc-core-2.95.3.tar.gz" | sha256sum -c - >/dev/null
if [[ ! -x $W/gcc/obj/gcc/cc1 ]]; then
	mkdir -p "$W/gcc" && tar -C "$W/gcc" -xzf "$W/dl/gcc-core-2.95.3.tar.gz"
	S=$W/gcc/gcc-2.95.3
	# host patch: this GCC predates x86-64 (use a modern config.guess/sub from any recent GNU tree and treat
	# x86_64 like i386 for the host); the we32k back end itself is untouched
	for f in $(find "$S" -name config.guess -o -name config.sub); do cp "${CONFIG_SRC:-$(dirname "$(ls /usr/share/misc/config.guess /usr/share/automake-*/config.guess 2>/dev/null | head -1)")}/$(basename "$f")" "$f"; done
	sed -i '3634s/i\[34567\]86-\*-linux-gnu\*)/i[34567]86-*-linux-gnu*|x86_64-*-linux-gnu*)/' "$S/gcc/configure"
	mkdir -p "$S/gcc/config/x86_64" && cp "$S/gcc/config/i386/xm-i386.h" "$S/gcc/config/x86_64/xm-x86_64.h"
	mkdir -p "$W/gcc/obj" && cd "$W/gcc/obj"
	export CC="gcc -std=gnu89 -w -fcommon -fno-strict-aliasing"
	"$S/configure" --target=we32k-att-sysv --prefix="$W/gcc/inst" --enable-languages=c >conf.log 2>&1
	make -k all-gcc CC="$CC" LANGUAGES=c >make.log 2>&1 || true
	make cpp CC="$CC" >cpp.log 2>&1 || true
	[[ -x gcc/cc1 && -x gcc/cccp ]] || { echo "GCC 2.95.3 cc1/cccp did not build (see $W/gcc/obj/make.log)" >&2; exit 1; }
fi
G=$W/gcc/obj/gcc
cd "$W/cry"
while read -r sum f; do
	[[ -f $f ]] || curl -sSL -o "$f" "https://raw.githubusercontent.com/B-Con/crypto-algorithms/$CA_COMMIT/$f"
done < <(grep -v '^#' "$HERE/crypto-algorithms.sha256")
(grep -v '^#' "$HERE/crypto-algorithms.sha256" | sha256sum -c - >/dev/null)
mkdir -p inc
printf 'typedef unsigned int size_t;\n#define NULL ((void*)0)\n' >inc/stddef.h
printf 'void *memcpy(void*,const void*,unsigned int);void *memset(void*,int,unsigned int);int memcmp(const void*,const void*,unsigned int);\n' >inc/memory.h
printf '#include <memory.h>\n' >inc/string.h
printf 'void *malloc(unsigned int);void free(void*);\n' >inc/stdlib.h
printf 'int printf(const char*,...);\n' >inc/stdio.h
for f in aes arcfour base64 blowfish des md2 md5 rot-13 sha1 sha256; do
	"$G/cccp" -I inc $f.c >$f.i 2>/dev/null
	"$G/cc1" -quiet -O2 $f.i -o $f.s
done
python3 "$HERE/gcc_to_asl.py" crypto.asm aes.s arcfour.s base64.s blowfish.s des.s md2.s md5.s rot-13.s sha1.s sha256.s
"$ASL" -cpu we32100 -L crypto.asm >asl.log 2>&1 || { tail -20 asl.log; exit 1; }
"$P2BIN" crypto.p crypto.bin >/dev/null
python3 -I - <<'PY'
d = open('crypto.bin', 'rb').read()
open('crypto.bin', 'wb').write(d.ljust(0x40100 - 0x10000, b'\x78'))     # stub area for external functions: rsb
import re
lst = open('crypto.lst').read()
sym = {m.group(1).lower(): int(m.group(2), 16) for m in re.finditer(r'(\w+)\s*:\s*([0-9A-F]+)\s+C', lst)}
funcs = [x.strip() for x in open('crypto.asm.funcs') if x.strip()]
open('entries.txt', 'w').write(''.join(f'{x} {sym[x.lower()]:x}\n' for x in funcs if x.lower() in sym))
PY
BASE_ADDR=0x10000 "$HERE/ghidra-script.sh" raw WE32100:BE:32:default crypto.bin RealCheck.java "$W/real/sum.txt" "$W/real/lst.txt" 500 "$W/cry/entries.txt"
cat "$W/real/sum.txt"
python3 "$HERE/real_compare.py" crypto.bin 10000 "$W/real/lst.txt"
