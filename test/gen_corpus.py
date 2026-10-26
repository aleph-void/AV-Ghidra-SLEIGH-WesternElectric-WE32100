#!/usr/bin/env python3
"""Decode-test corpora for the WE 32100 module.

  gen_corpus.py enum   <out.bin> [seed]    structured sweep: every opcode x every descriptor value at every
                                            operand position, plus every {type}-prefix x descriptor
  gen_corpus.py random <out.bin> <count> <seed>

Each test is one 32-byte slot.  SIG lists, for the opcodes that take operand bytes, how many descriptor
operands they have ('d'), a 32-bit coprocessor word followed by descriptors ('c') or a plain 1/2-byte
displacement ('b' / 'h').  The table is the shape of the opcode map as used by the SIMH 3B2 simulator
(open-simh/3B2/3b2_cpu.c); it only steers where the sweeps put operand bytes, the expectations come from
the reference disassembler, not from this table.
"""
import random
import sys

SIG = {2: ('c', 1), 3: ('c', 2), 4: ('d', 2), 6: ('c', 1), 7: ('c', 2), 12: ('d', 2), 16: ('d', 1), 19: ('c', 1), 20: ('b', 1), 23: ('c', 1), 24: ('d', 1), 28: ('d', 1), 30: ('d', 1), 31: ('d', 1), 32: ('d', 1), 34: ('c', 1), 35: ('c', 2), 36: ('d', 1), 40: ('d', 1), 42: ('d', 1), 43: ('d', 1), 44: ('d', 2), 50: ('c', 0), 51: ('c', 1), 52: ('d', 1), 54: ('h', 1), 55: ('b', 1), 56: ('d', 2), 58: ('d', 2), 59: ('d', 2), 60: ('d', 2), 62: ('d', 2), 63: ('d', 2), 66: ('h', 1), 67: ('b', 1), 70: ('h', 1), 71: ('b', 1), 74: ('h', 1), 75: ('b', 1), 78: ('h', 1), 79: ('b', 1), 82: ('h', 1), 83: ('b', 1), 86: ('h', 1), 87: ('b', 1), 90: ('h', 1), 91: ('b', 1), 94: ('h', 1), 95: ('b', 1), 98: ('h', 1), 99: ('b', 1), 102: ('h', 1), 103: ('b', 1), 106: ('h', 1), 107: ('b', 1), 110: ('h', 1), 111: ('b', 1), 118: ('h', 1), 119: ('b', 1), 122: ('h', 1), 123: ('b', 1), 126: ('h', 1), 127: ('b', 1), 128: ('d', 1), 130: ('d', 1), 131: ('d', 1), 132: ('d', 2), 134: ('d', 2), 135: ('d', 2), 136: ('d', 2), 138: ('d', 2), 139: ('d', 2), 140: ('d', 2), 142: ('d', 2), 143: ('d', 2), 144: ('d', 1), 146: ('d', 1), 147: ('d', 1), 148: ('d', 1), 150: ('d', 1), 151: ('d', 1), 156: ('d', 2), 158: ('d', 2), 159: ('d', 2), 160: ('d', 1), 164: ('d', 2), 166: ('d', 2), 167: ('d', 2), 168: ('d', 2), 170: ('d', 2), 171: ('d', 2), 172: ('d', 2), 174: ('d', 2), 175: ('d', 2), 176: ('d', 2), 178: ('d', 2), 179: ('d', 2), 180: ('d', 2), 182: ('d', 2), 183: ('d', 2), 184: ('d', 2), 186: ('d', 2), 187: ('d', 2), 188: ('d', 2), 190: ('d', 2), 191: ('d', 2), 192: ('d', 3), 196: ('d', 3), 198: ('d', 3), 199: ('d', 3), 200: ('d', 4), 202: ('d', 4), 203: ('d', 4), 204: ('d', 4), 206: ('d', 4), 207: ('d', 4), 208: ('d', 3), 210: ('d', 3), 211: ('d', 3), 212: ('d', 3), 216: ('d', 3), 220: ('d', 3), 222: ('d', 3), 223: ('d', 3), 224: ('d', 1), 228: ('d', 3), 230: ('d', 3), 231: ('d', 3), 232: ('d', 3), 234: ('d', 3), 235: ('d', 3), 236: ('d', 3), 238: ('d', 3), 239: ('d', 3), 240: ('d', 3), 242: ('d', 3), 243: ('d', 3), 244: ('d', 3), 246: ('d', 3), 247: ('d', 3), 248: ('d', 3), 250: ('d', 3), 251: ('d', 3), 252: ('d', 3), 254: ('d', 3), 255: ('d', 3)}

SLOT = 32
PREFIXES = [0xE0, 0xE2, 0xE3, 0xE4, 0xE6, 0xE7]
FILL = 0x51          # (%r1): a valid operand in every role (source, destination, address)


def slot(bs):
    bs = bytes(bs)[:SLOT]
    return bs.ljust(SLOT, b'\x00')


def rnd_bytes(rng, n):
    return bytes(rng.randrange(256) for _ in range(n))


def enum(seed):
    rng = random.Random(seed)
    out = []
    for op in range(256):
        if op == 0x30:
            for b2 in range(256):
                out.append(slot(bytes([0x30, b2]) + rnd_bytes(rng, 30)))
            continue
        kind, n = SIG.get(op, (None, 0))
        if kind is None or kind in 'bh':
            for _ in range(4):
                out.append(slot(bytes([op]) + rnd_bytes(rng, 31)))
            continue
        head = bytes([op]) + (rnd_bytes(rng, 4) if kind == 'c' else b'')
        for i in range(n):
            positions = [i]
            for d in range(256):
                for variant in ('plain',) + tuple(PREFIXES):
                    if variant != 'plain' and not (i == 0 or i == n - 1):
                        continue
                    ops = []
                    for j in range(n):
                        if j == i:
                            ops += [d] if variant == 'plain' else [variant, d]
                        else:
                            ops.append(FILL)
                        # operand data bytes (immediates, displacements) after the descriptor
                        if j == i:
                            ops += list(rnd_bytes(rng, 5))
                    out.append(slot(head + bytes(ops)))
    # a {type} prefix stays in force for the following operands: prefix at operand j, descriptor sweep at a
    # later operand i (a representative set of descriptors), then two prefixes in a row
    reps = ([0x40 + r for r in range(16)] + [0x50 + r for r in (0, 1, 2, 7, 12, 14)] + [0x60, 0x6a, 0x6e, 0x6f, 0x70, 0x7a, 0x7e,
            0x7f, 0x4f, 0x5f, 0x00, 0x3f, 0xf0, 0xff, 0x80, 0x82, 0x8c, 0x90, 0x9c, 0xa0, 0xac, 0xb0, 0xbc, 0xc0, 0xcc, 0xcf, 0xd0,
            0xdc, 0xef, 0x4b, 0x5b])
    for op in range(256):
        kind, n = SIG.get(op, (None, 0))
        if kind not in ('d', 'c') or n < 2:
            continue
        head = bytes([op]) + (rnd_bytes(rng, 4) if kind == 'c' else b'')
        for j in range(n - 1):
            for i in range(j + 1, n):
                for pj in PREFIXES:
                    for d in reps:
                        ops = []
                        for k in range(n):
                            if k == j:
                                ops += [pj, FILL]
                            elif k == i:
                                ops += [d] + list(rnd_bytes(rng, 5))
                            else:
                                ops.append(FILL)
                        out.append(slot(head + bytes(ops)))
        for p0 in PREFIXES:
            for p1 in PREFIXES:
                for d0 in (0x40, 0x4b, 0x51, 0x05, 0xf2):
                    for d1 in (0x41, 0x4b, 0x52, 0x6c, 0x7c):
                        ops = [p0, d0, p1, d1] + [FILL] * (n - 2)
                        out.append(slot(head + bytes(ops)))
    return out


def rand(count, seed):
    rng = random.Random(seed)
    valid_desc = [0x40 + r for r in range(16)] + [0x50 + r for r in range(16)] + [0x60 + r for r in range(16)] + \
                 [0x70 + r for r in range(16)] + [0xC0 + r for r in range(16)] + [0x80 + r for r in range(16)] + \
                 [0x90 + r for r in range(16)] + [0xA0 + r for r in range(16)] + [0xB0 + r for r in range(16)] + \
                 [0xD0 + r for r in range(16)] + [0xE0, 0xE2, 0xE3, 0xE4, 0xE6, 0xE7, 0xEF] + list(range(0x40)) + \
                 list(range(0xF0, 0x100))
    out = []
    for _ in range(count):
        op = rng.randrange(256)
        bs = [op]
        if op == 0x30:
            bs.append(rng.choice([0x09, 0x0D, 0x13, 0x19, 0x1F, 0x2F, 0x35, 0x45, 0x61, 0xAC, 0xC8, rng.randrange(256)]))
        while len(bs) < SLOT:
            if rng.random() < 0.55:
                bs.append(rng.choice(valid_desc))
            else:
                bs.append(rng.randrange(256))
        out.append(slot(bs))
    return out


if __name__ == '__main__':
    mode, outf = sys.argv[1], sys.argv[2]
    if mode == 'enum':
        data = enum(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    else:
        data = rand(int(sys.argv[3]), int(sys.argv[4]))
    open(outf, 'wb').write(b''.join(data))
    print(f'{len(data)} slots', file=sys.stderr)
