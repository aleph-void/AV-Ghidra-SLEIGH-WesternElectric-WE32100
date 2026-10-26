#!/usr/bin/env python3
"""Compare the module's decode (DumpSlots output) with MAME unidasm (mame_dis.py output), slot by slot.

  compare.py <ghidra.txt> <mame.txt> <corpus.bin> [--slot 32] [--show N] [--details PREFIX]

Classes: agree-exact (same text apart from number formatting), agree-semantic (same instruction after the
documented mnemonic aliases), both-invalid, and every difference bucketed.  Exit status 1 when a bucket
that is not explained below is non-empty.
"""
import re
import sys
from collections import Counter, defaultdict

# MAME names that differ from the AT&T mnemonics used by this module (and by asl / SIMH): by opcode
ALIAS = {
    0xc8: 'INSFW', 0xca: 'INSFH', 0xcb: 'INSFB', 0xcc: 'EXTFW', 0xce: 'EXTFH', 0xcf: 'EXTFB',
    0x50: 'RGEQU', 0x58: 'RLSSU', 0x52: 'BGEUH', 0x53: 'BGEUB', 0x5a: 'BLUH', 0x5b: 'BLUB',
    0x66: 'BNEUH', 0x67: 'BNEUB', 0x6e: 'BEUH', 0x6f: 'BEUB',
}
# Confirmed MAME disassembler errors (SIMH and asl agree with each other and with the opcode map):
MAME_BUG_OPS = {
    0x06: 'MAME prints SPOPRT (0x06) as SPOPRD',
    0x07: 'MAME prints SPOPT2 (0x07) as SPOPD2',
    0x60: 'MAME prints RVC (0x60) as RVS',
    0xa2: 'MAME decodes undefined opcode 0xa2 as PUSHW',
    0xa3: 'MAME decodes undefined opcode 0xa3 as PUSHW',
}
MAME_BUG_NAMES = {0x06: ('SPOPRD', 'SPOPRT'), 0x07: ('SPOPD2', 'SPOPT2'), 0x60: ('RVS', 'RVC')}

NUM = re.compile(r'-?0x[0-9a-fA-F]+|-?\d+')


def norm_num(m):
    t = m.group(0)
    v = int(t, 16) if 'x' in t else int(t)
    return str(v & 0xffffffff)


def split_ops(s):
    ops, depth, cur = [], 0, ''
    for ch in s:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        if ch == ',' and depth == 0:
            ops.append(cur)
            cur = ''
        else:
            cur += ch
    if cur:
        ops.append(cur)
    return ops


def parse(text):
    """-> (mnemonic, [operand strings])"""
    text = text.strip()
    m = re.match(r'(\S+)\s*(.*)$', text)
    if not m:
        return '', []
    return m.group(1), split_ops(m.group(2).strip())


def canon_op(o, mame, addr, mnem):
    o = o.strip()
    abs_cmt = None
    m = re.search(r'/\*\s*(0x[0-9a-fA-F]+)\s*\*/', o)
    if m:
        abs_cmt = int(m.group(1), 16) & 0xffffffff
        o = o[:m.start()].strip()
    # pc-relative with constant displacement -> absolute
    m = re.match(r'^(\{\w+\})?(-?0x[0-9a-fA-F]+|-?\d+)\(%pc\)$', o)
    if m and not o.startswith('*'):
        d = int(m.group(2), 16) if 'x' in m.group(2) else int(m.group(2))
        return (m.group(1) or '') + 'PC:' + str((addr + d) & 0xffffffff)
    if abs_cmt is not None and not re.search(r'[()%]', o):
        return 'PC:' + str(abs_cmt)
    if not mame and (mnem in ('JMP', 'JSB', 'CALL') or mnem.startswith('B')):
        m = re.fullmatch(r'(\{\w+\})?(-?(?:0x[0-9a-fA-F]+|\d+))', o)
        if m:
            v = int(m.group(2), 16) if 'x' in m.group(2) else int(m.group(2))
            return (m.group(1) or '') + 'PC:' + str(v & 0xffffffff)
    return NUM.sub(norm_num, o)


def mnemonic_needs_memory(text):
    """SPOPxx operands and the MOVTRW source must be memory operands (not register, literal, immediate, {type})."""
    mn, ops = parse(text)
    if mn.startswith('SPOP') and mn != 'SPOP':
        need = ops[1:]
    elif mn == 'MOVTRW':
        need = ops[:1]
    else:
        return False
    return any(o.strip().startswith(('{', '%', '&')) for o in need)


def load(path):
    d = {}
    for line in open(path):
        line = line.rstrip('\n')
        if not line:
            continue
        i, n, text = (line.split(' ', 2) + [''])[:3]
        d[int(i)] = (int(n), text)
    return d


def main():
    args = sys.argv[1:]
    gh = load(args[0])
    mm = load(args[1])
    corpus = open(args[2], 'rb').read()
    slot = int(args[args.index('--slot') + 1]) if '--slot' in args else 32
    show = int(args[args.index('--show') + 1]) if '--show' in args else 6
    details = args[args.index('--details') + 1] if '--details' in args else None
    cnt = Counter()
    bugs = Counter()
    buckets = defaultdict(list)
    n = len(gh)
    for i in range(n):
        gl, gt = gh[i]
        ml, mt = mm.get(i, (0, ''))
        b = corpus[i * slot:(i + 1) * slot]
        op = b[0]
        addr = i * slot
        m_invalid = (mt == 'reserved' or 'invalid(' in mt or 'reserved(' in mt or mt == '')
        g_invalid = (gl == 0)
        key_hex = b[:12].hex()
        if m_invalid and g_invalid:
            cnt['both-invalid'] += 1
            continue
        if op in MAME_BUG_OPS and op != 0x30:
            # MAME's own error: compare as the correct instruction when the correct mnemonic is ours
            bugs[MAME_BUG_OPS[op]] += 1
            if op in (0xa2, 0xa3):
                if not g_invalid:
                    buckets['module decodes undefined opcode %#x' % op].append((i, key_hex, gt, mt))
                else:
                    cnt['explained: MAME decodes undefined opcode 0xa2 / 0xa3 as PUSHW (module: invalid)'] += 1
                continue
            mt = mt.replace(MAME_BUG_NAMES[op][0], MAME_BUG_NAMES[op][1], 1)
        if (not m_invalid) and g_invalid and mnemonic_needs_memory(mt):
            # the manual (and asl, SIMH) require a memory operand here; MAME accepts any operand
            cnt['mame-lenient: non-memory operand of a coprocessor instruction / MOVTRW source'] += 1
            continue
        if m_invalid and not g_invalid and parse(gt)[0] in ('JMP', 'MOVAW', 'MOVTRW') and parse(gt)[1] and \
                parse(gt)[1][0].startswith('{'):
            # the manual allows an expanded-operand type on the address operand of JMP / MOVAW / MOVTRW
            # (asl assembles it); MAME rejects it
            cnt['explained: {type} prefix on a JMP / MOVAW / MOVTRW address operand (manual and asl allow it, MAME rejects it)'] += 1
            continue
        if m_invalid != g_invalid:
            kind = 'MAME invalid/reserved, module valid' if m_invalid else 'MAME valid, module BAD'
            buckets[kind].append((i, key_hex, gt, mt))
            cnt[kind] += 1
            continue
        gm, gops = parse(gt)
        mm_, mops = parse(mt)
        mm2 = ALIAS.get(op, mm_) if op != 0x30 else mm_
        if gl != ml:
            buckets['length differs'].append((i, key_hex, gt, mt))
            cnt['length differs'] += 1
            continue
        gc = [canon_op(o, False, addr, gm) for o in gops]
        mc = [canon_op(o, True, addr, mm_) for o in mops]
        if gm == mm_ and gc == mc and gt.count('PC:') == 0:
            cnt['agree-exact'] += 1
            # plain text equal modulo number formatting
            continue
        if gm == mm2 and gc == mc:
            cnt['agree-semantic'] += 1
            continue
        kind = 'mnemonic differs' if gm != mm2 else 'operands differ'
        buckets[kind].append((i, key_hex, gt, mt))
        cnt[kind] += 1
    total = sum(cnt.values())
    print(f'slots {n}')
    for k, v in sorted(cnt.items(), key=lambda kv: -kv[1]):
        print(f'  {v:8d}  {k}')
    if bugs:
        print('  confirmed MAME disassembler errors among the slots above (compared with the corrected mnemonic):')
        for k, v in bugs.items():
            print(f'     {v:8d}  {k}')
    bad = 0
    for k, lst in buckets.items():
        print(f'-- {k}: {len(lst)}')
        for (i, hx, gt, mt) in lst[:show]:
            print(f'     slot {i} bytes {hx}\n         module: {gt}\n         MAME:   {mt}')
        if details:
            with open(f'{details}_{re.sub("[^a-z0-9]+", "_", k.lower())}.txt', 'w') as f:
                for (i, hx, gt, mt) in lst:
                    f.write(f'{i}\t{hx}\t{gt}\t{mt}\n')
        bad += len(lst)
    print('UNEXPLAINED DIFFERENCES: %d' % bad)
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
