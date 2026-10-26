#!/usr/bin/env python3
"""Assemble a large set of instruction forms with asl (cpu we32100) and write the corpus for DumpSlots.

  asl_forms.py <workdir> [seed]

Writes forms.asm (one instruction per line), forms.lst (asl listing), forms.bin (one 64-byte slot per
instruction, the bytes asl produced) and forms.src (the source text of each slot).  asl follows the
Information Manual's operand rules (which address modes each operand may use, where the {type} prefix is
illegal), so it is an independent encoder to check the module's decoder against.
"""
import os
import random
import re
import shutil
import subprocess
import sys

ASL = os.environ.get('ASL') or shutil.which('asl') or (os.path.expanduser('~/.cache/ghidra-rare-scratch/tools/asl/bin/asl'))

REGS = ['%r0', '%r1', '%r2', '%r3', '%r4', '%r5', '%r6', '%r7', '%r8', '%fp', '%ap', '%sp', '%pcbp', '%isp']
LITS = ['&0', '&1', '&5', '&63', '&-1', '&-16']
IMMS = ['&64', '&0x7f', '&0x80', '&-17', '&-128', '&-129', '&0x1234', '&0x7fff', '&0x8000', '&-32768', '&-32769',
        '&0x12345678', '&0x80000000', '&-1000000']
MEMS = ['(%r1)', '(%r7)', '(%fp)', '0(%r2)', '4(%fp)', '14(%ap)', '15(%ap)', '0x10(%r3)', '-0x10(%r3)', '-128(%r4)',
        '127(%r4)', '0x100(%r5)', '-129(%r6)', '0x7fff(%r1)', '0x12345(%r2)', '-0x12345(%r2)', '*0x10(%r3)', '*0x100(%r4)',
        '*0x12345(%r5)', '$0x2000', '*$0x2000', '$0x12345678', '*$0x80000000', '0x10(%pc)', '0x1000(%pc)', '4(%sp)',
        '*4(%sp)', '(%ap)', '8(%ap)', '*8(%fp)']
TYPES = ['{sbyte}', '{ubyte}', '{shalf}', '{uhalf}', '{sword}', '{uword}', '{byte}', '{half}', '{word}']


def pick(rng, cls, prefix_ok):
    if cls == 'r':
        pool = REGS + ['%psw'] + LITS + IMMS + MEMS
    elif cls in 'wm':
        pool = REGS + ['%psw'] + MEMS
    elif cls == 'a':
        pool = MEMS
    else:
        raise ValueError(cls)
    op = rng.choice(pool)
    if prefix_ok and rng.random() < 0.25:
        op = rng.choice(TYPES) + op
    return op


def parse_fmt(fmt):
    """'-r-w' -> [(class, prefix_ok), ...]"""
    out, ok = [], True
    for ch in fmt:
        if ch == '-':
            ok = False
        else:
            out.append((ch, ok))
            ok = True
    return out


# mnemonic, operand format (asl's table, WE32100 instructions only)
def table():
    t = []
    for b, s in (('B', 'B'), ('H', 'H'), ('W', 'W')):
        for nm in ('ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'AND', 'XOR', 'OR'):
            t.append((f'{nm}{b}2', 'rw'))
            t.append((f'{nm}{b}3', 'rrw'))
        for nm in ('MOV', 'MCOM', 'MNEG'):
            t.append((f'{nm}{b}', 'rw'))
        for nm in ('CMP', 'BIT'):
            t.append((f'{nm}{b}', 'rr'))
        for nm in ('DEC', 'INC', 'CLR'):
            t.append((f'{nm}{b}', 'm'))
        t.append((f'TST{b}', 'r'))
        t.append((f'SWAP{b}I', '-a'))
        t.append((f'EXTF{b}', 'rrrw'))
        t.append((f'INSF{b}', 'rrrw'))
    for nm in ('ALSW3', 'ARSB3', 'ARSH3', 'ARSW3', 'LLSB3', 'LLSH3', 'LLSW3', 'LRSW3', 'ROTW'):
        t.append((nm, 'rrw'))
    t += [('POPW', '-m'), ('PUSHW', '-r'), ('PUSHAW', '-a'), ('JMP', 'a'), ('JSB', '-a'), ('CALL', '-a-a'),
          ('MOVAW', 'aw'), ('MOVTRW', 'aw')]
    return t


def main():
    work = os.path.abspath(sys.argv[1])
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    rng = random.Random(seed)
    os.makedirs(work, exist_ok=True)
    srcs = []
    for mn, fmt in table():
        ops = parse_fmt(fmt)
        n = 40 if len(ops) > 1 else 30
        seen = set()
        for _ in range(n * 3):
            line = f'{mn.lower()}\t' + ','.join(pick(rng, c, ok) for c, ok in ops)
            if line in seen:
                continue
            seen.add(line)
            srcs.append(line)
            if len(seen) >= n:
                break
    # fixed-form instructions
    fixed = ['nop', 'ret', 'rsb', 'bpt', 'wait', 'cflush', 'mverno', 'enbvjmp', 'disvjmp', 'intack', 'movblw', 'strend',
             'strcpy', 'gate', 'retg', 'callps', 'retps', 'nop2 0x12', 'nop3 0x1234', 'extop 0x2f',
             'save %r3', 'save %r0', 'save %fp', 'restore %r3', 'restore %r8', 'spop 0x12345678']
    for f in fixed:
        srcs.append(f.replace(' ', '\t', 1))
    for nm in ('spoprd', 'spoprs', 'spoprt', 'spopwd', 'spopws', 'spopwt'):
        for m in rng.sample(MEMS, 6):
            srcs.append(f'{nm}\t0xdeadbeef,{m}')
    for nm in ('spopd2', 'spops2', 'spopt2'):
        for i in range(6):
            srcs.append(f'{nm}\t0x01234567,{rng.choice(MEMS)},{rng.choice(MEMS)}')
    # one-line-per-instruction file; every line at its own address
    lines = ['\tcpu\twe32100', '\tpage\t0']
    for i, s in enumerate(srcs):
        lines.append(f'\torg\t{0x1000 + 0x40 * i:#x}')
        lines.append('\t' + s)
    open(os.path.join(work, 'forms.asm'), 'w').write('\n'.join(lines) + '\n')
    r = subprocess.run([ASL, '-cpu', 'we32100', '-L', '-o', os.path.join(work, 'forms.p'), 'forms.asm'],
                       capture_output=True, text=True, cwd=work)
    errs = [l for l in (r.stdout + r.stderr).split('\n') if 'error' in l.lower() and 'errors' not in l.lower()]
    # lines that asl rejects are dropped (illegal operand combinations); keep a list
    bad = set()
    for l in errs:
        m = re.match(r'.*forms\.asm\((\d+)\)', l)
        if m:
            bad.add(int(m.group(1)))
    # asl reports "file(line):" before the message
    for m in re.finditer(r'forms\.asm\((\d+)\)', r.stdout + r.stderr):
        pass
    print(len(srcs), 'forms,', len(bad), 'rejected lines')
    # listing: address then bytes; continuation lines have only an address (second column)
    lst = open(os.path.join(work, 'forms.lst')).read().split('\n')
    code = {}
    cur = None
    for l in lst:
        m = re.match(r'\s*(\d+)/\s*([0-9A-F]+) : ((?:[0-9A-F]{2} ?)*)\s*(.*)$', l)
        if m and m.group(4).strip():
            cur = int(m.group(2), 16)
            code.setdefault(cur, bytearray()).extend(bytes.fromhex(m.group(3).replace(' ', '')))
            continue
        m = re.match(r'\s*([0-9A-F]+) : ((?:[0-9A-F]{2} ?)+)\s*$', l)
        if m and cur is not None:
            code[cur].extend(bytes.fromhex(m.group(2).replace(' ', '')))
    out = bytearray()
    with open(os.path.join(work, 'forms.src'), 'w') as f:
        for i, s in enumerate(srcs):
            a = 0x1000 + 0x40 * i
            b = bytes(code.get(a, b''))
            out += b.ljust(64, b'\0')[:64]
            f.write(f'{i}\t{len(b)}\t{s}\n')
    open(os.path.join(work, 'forms.bin'), 'wb').write(bytes(out))


if __name__ == '__main__':
    main()
