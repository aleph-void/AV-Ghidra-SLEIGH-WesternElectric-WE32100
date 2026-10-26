#!/usr/bin/env python3
"""Compare the module's decode of asl-assembled instructions with the assembler source.

  asl_compare.py <forms.gh> <forms.src>

forms.gh is DumpSlots output for forms.bin (64-byte slots, imported at 0x1000, asl's addresses);
forms.src has "<index> <length> <source line>".  Operands are compared after normalising numbers and
asl's {byte}/{half}/{word} aliases; pc-relative operands are compared by target address.
"""
import re
import sys

sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from compare import canon_op, parse  # noqa: E402

ALIAS = {'{byte}': '{ubyte}', '{half}': '{shalf}', '{word}': '{sword}'}
BASE, SLOT = 0x1000, 0x40


def fix_alias(o):
    return re.sub(r'\{\w+\}', lambda m: ALIAS.get(m.group(0), m.group(0)), o)


def ops_equal(a, b):
    """Equal, or immediates whose raw encoded bytes agree: the module displays an immediate as the raw
    unsigned 8/16/32-bit value, asl's source writes the signed number (&-128 is the byte 0x80)."""
    if a == b:
        return True
    ma = re.fullmatch(r'(\{\w+\})?&(\d+)', a)
    mb = re.fullmatch(r'(\{\w+\})?&(\d+)', b)
    if ma and mb and ma.group(1) == mb.group(1):
        va, vb = int(ma.group(2)), int(mb.group(2))
        return any((va & m) == vb for m in (0xff, 0xffff, 0xffffffff))
    return False


def main():
    gh = {}
    for l in open(sys.argv[1]):
        i, n, t = (l.rstrip('\n').split(' ', 2) + [''])[:3]
        gh[int(i)] = (int(n), t)
    agree = rejected = 0
    asl_bugs = []
    bad = []
    for l in open(sys.argv[2]):
        i, n, src = l.rstrip('\n').split('\t', 2)
        i, n = int(i), int(n)
        if n == 0:
            rejected += 1
            continue
        if src.split()[0] == 'ret':
            asl_bugs.append(src)   # asl assembles RET as 0x18 (RESTORE); the manual's opcode table says 0x08
            continue
        gl, gt = gh[i]
        addr = BASE + i * SLOT
        sm, sops = parse(src.replace('\t', ' '))
        sm = sm.upper()
        if gl == 0:
            bad.append((i, src, 'BAD', n))
            continue
        gm, gops = parse(gt)
        if gl != n:
            bad.append((i, src, f'length {gl} vs asl {n}: {gt}', n))
            continue
        sc = [canon_op(fix_alias(o), True, addr, sm) for o in sops]
        gc = [canon_op(o, False, addr, gm) for o in gops]
        # asl writes the coprocessor word as an operand (first), so does the module
        if sm == gm and len(sc) == len(gc) and all(ops_equal(a, b) for a, b in zip(sc, gc)):
            agree += 1
        else:
            bad.append((i, src, gt, n))
    print(f'asl forms: {agree} agree, {rejected} rejected by asl (illegal operand combinations), '
          f'{len(asl_bugs)} skipped (confirmed asl bug: RET encoded as 0x18), {len(bad)} differ')
    for i, src, gt, n in bad[:40]:
        print(f'  slot {i}: asl source "{src}" -> module "{gt}"')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
