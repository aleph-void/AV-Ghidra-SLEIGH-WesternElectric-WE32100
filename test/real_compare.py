#!/usr/bin/env python3
"""Compare every instruction Ghidra disassembled in a raw image with MAME unidasm at the same address.

  real_compare.py <image.bin> <base-hex> <listing.txt>      (listing: "<addr-hex> <len> <text>")
"""
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import ALIAS, MAME_BUG_NAMES, canon_op, parse  # noqa: E402

UNIDASM = os.environ.get('UNIDASM', shutil.which('unidasm') or 'unidasm')


def mame(args):
    img, base, addr = args
    for _ in range(5):
        r = subprocess.run([UNIDASM, img, '-arch', 'we32100', '-basepc', format(addr, 'x'), '-skip', str(addr - base),
                            '-count', '1'], capture_output=True, text=True)
        if r.stdout.strip():
            line = r.stdout.strip().split('\n')[0]
            _, _, rest = line.partition(': ')
            raw, _, text = rest.partition('  ')
            return len(raw.split()), text.strip(), int(raw.split()[0], 16)
    raise SystemExit('no unidasm output')


def main():
    img, base = sys.argv[1], int(sys.argv[2], 16)
    rows = []
    for l in open(sys.argv[3]):
        a, n, t = l.rstrip('\n').split(' ', 2)
        rows.append((int(a, 16), int(n), t))
    with ThreadPoolExecutor(max_workers=12) as ex:
        res = list(ex.map(mame, [(img, base, a) for a, _, _ in rows]))
    agree = 0
    bad = []
    for (a, n, t), (ml, mt, op) in zip(rows, res):
        gm, gops = parse(t)
        mm, mops = parse(mt)
        if op in MAME_BUG_NAMES and mm == MAME_BUG_NAMES[op][0]:
            mm = MAME_BUG_NAMES[op][1]
        mm = ALIAS.get(op, mm)
        gc = [canon_op(o, False, a, gm) for o in gops]
        mc = [canon_op(o, True, a, mm) for o in mops]
        if ml == n and gm == mm and gc == mc:
            agree += 1
        else:
            bad.append((a, t, mt))
    print(f'{len(rows)} instructions, {agree} identical to MAME (modulo documented aliases), {len(bad)} differ')
    for a, t, mt in bad[:20]:
        print(f'  {a:x}: module "{t}"  MAME "{mt}"')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
