#!/usr/bin/env python3
"""Convert the assembly written by GCC 2.95.3 (--target=we32k-att-sysv, cc1 -O2) to asl syntax.

  gcc_to_asl.py <out.asm> <file.s>...

Only the AT&T assembler conveniences that GCC uses are expanded: save/ret &n, call &n/m, the zero- and
sign-extending moves, unsigned divide / modulo, the j<cc> mnemonics, local labels, .byte/.word/.align and the
.text/.data split.  Undefined (external) functions get addresses in a stub area.  Every file's code comes
first, then its data; labels are made unique per file.
"""
import re
import sys

JCC = {'je': 'be', 'jne': 'bne', 'jl': 'bl', 'jle': 'ble', 'jg': 'bg', 'jge': 'bge', 'jlu': 'blu', 'jleu': 'bleu',
       'jgu': 'bgu', 'jgeu': 'bgeu', 'jmp': 'br', 'jvc': 'bvc', 'jvs': 'bvs'}


def conv_operand_list(ops):
    return ops


def main():
    out = ['\tcpu\twe32100', '\tpage\t0', '\texecmode\tkernel', '\torg\t0x10000']
    defined, used, funcs = set(), set(), set()
    for n, fn in enumerate(sys.argv[2:]):
        text, data = [], []
        cur = text
        suffix = f'_{n}'

        def lab(x):
            return re.sub(r'\.(L\w+)', lambda m: m.group(1) + suffix, x)
        for line in open(fn):
            line = line.rstrip().split('#')[0].rstrip()
            if not line.strip():
                continue
            m = re.match(r'^\s*([\w.]+):\s*(.*)$', line)
            if m:
                name = m.group(1)
                if name.startswith(('gcc2_compiled', '__gnu_compiled')):
                    continue
                if name.startswith('.L'):
                    name = lab(name)
                else:
                    defined.add(name)
                    if cur is text:
                        funcs.add(name)
                cur.append(f'{name}:')
                line = m.group(2)
                if not line.strip():
                    continue
            s = line.strip()
            parts = re.split(r'\s+', s, maxsplit=1)
            mn, rest = parts[0], (parts[1] if len(parts) > 1 else '')
            mn = mn.lower()
            rest = lab(rest.strip())
            if mn in ('.file', '.globl', '.ident', '.size', '.type'):
                continue
            if mn == '.text':
                cur = text
                continue
            if mn == '.data':
                cur = data
                continue
            if mn == '.align':
                cur.append(f'\talign\t{rest}')
                continue
            if mn == '.byte':
                cur.append(f'\tbyte\t{rest}')
                continue
            if mn == '.word':
                cur.append(f'\tword\t{rest}')
                continue
            if mn == '.half':
                cur.append(f'\thalf\t{rest}')
                continue
            if mn in ('.comm', '.lcomm', '.zero', '.string', '.ascii', '.asciz'):
                raise SystemExit(f'{fn}: unhandled {s}')
            ops = [o.strip() for o in re.split(r',(?![^()]*\))', rest)] if rest else []
            if mn == 'save':
                k = int(ops[0].lstrip('&'))
                cur.append(f'\tsave\t%r{9 - k}')
                continue
            if mn == 'ret':
                k = int(ops[0].lstrip('&')) if ops else 0
                cur.append(f'\trestore\t%r{9 - k}')
                cur.append('\tbyte\t0x08')
                continue
            if mn == 'call':
                m2 = re.fullmatch(r'&(\d+)/(\d+)', ops[0])
                tgt = ops[1]
                if re.fullmatch(r'[A-Za-z_]\w*', tgt):
                    used.add(tgt)
                    tgt = '$' + tgt if False else tgt
                cur.append(f'\tcall\t-{m2.group(1)}(%sp),{tgt}')
                continue
            if mn in ('movzbw', 'movzhw', 'movbhw', 'movbbh', 'movsbw'):
                s_, d_ = ops
                if mn == 'movzbw':
                    cur.append(f'\tmovb\t{s_},{{uword}}{d_}')
                elif mn == 'movzhw':
                    cur.append(f'\tmovh\t{{uhalf}}{s_},{{uword}}{d_}')
                else:
                    cur.append(f'\tmovb\t{{sbyte}}{s_},{{sword}}{d_}')
                continue
            if mn in ('umodw2', 'udivw2'):
                base = 'modw2' if mn == 'umodw2' else 'divw2'
                cur.append(f'\t{base}\t{{uword}}{ops[0]},{{uword}}{ops[1]}')
                continue
            if mn in JCC:
                cur.append(f'\t{JCC[mn]}\t{ops[0]}')
                continue
            cur.append('\t' + mn + ('\t' + ','.join(ops) if ops else ''))
        out += text + data
    stubs = sorted(x for x in used if x not in defined)
    for i, x in enumerate(stubs):
        out.append(f'{x}\tequ\t{0x40000 + 8 * i:#x}')
    open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
    open(sys.argv[1] + '.funcs', 'w').write('\n'.join(sorted(funcs)) + '\n')


if __name__ == '__main__':
    main()
