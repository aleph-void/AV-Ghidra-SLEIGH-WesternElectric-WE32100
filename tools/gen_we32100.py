#!/usr/bin/env python3
"""Generate data/languages/WE32100.sinc (the WE 32100 SLEIGH specification).

  tools/gen_we32100.py > data/languages/WE32100.sinc

The WE 32100 is orthogonal: every operand may be a register, memory, literal or immediate, and every
operand has a data type (byte/halfword/word, signed or unsigned) that comes from the opcode or from an
{expanded-operand type} prefix, which stays in force for the operands that follow it.  SLEIGH needs ONE
instruction constructor per opcode when operands have different lengths, so the operand tables carry the
variation and talk to each other through the instruction's context:

  et    effective operand type (0 ub, 1 sb, 2 uh, 3 sh, 4 uw, 5 sw).  Each opcode sets the default;
        a prefix constructor overrides it for its operand and for the operands after it.
  kd/dn kind (1 register, 2 %psw, 3 memory) and number of the destination register
  det   type of the destination;  ota / otb  signedness of source operands a / b;  spsw  %psw is a source

  * source tables (sa, sb, sc) export the operand read and extended to 32 bits by its type;
  * destination tables (dw write-only, dm read-modify-write) record the destination in the context, put a
    memory destination's address in the scratch register DA and (dm) export the old value;
  * the instruction leaves its result in DV and builds the zero-length tables `commit` (stores DV to the
    destination named by the context) and fl_* (condition codes, selected by det).

Semantics follow the WE 32100 Microprocessor Information Manual (AT&T, Jan 1985); the SIMH 3B2 simulator
was used as a cross-check.  GHIDRA-RARE.md lists where they differ.
"""
import sys

# type name -> (code, bits, signed, display)
TY = {'ub': (0, 8, False, '{ubyte}'), 'sb': (1, 8, True, '{sbyte}'), 'uh': (2, 16, False, '{uhalf}'),
      'sh': (3, 16, True, '{shalf}'), 'uw': (4, 32, False, '{uword}'), 'sw': (5, 32, True, '{sword}')}
PFX = {'uw': 0, 'uh': 2, 'ub': 3, 'sw': 4, 'sh': 6, 'sb': 7}   # register field of the type prefix (mode 14)
DEFT = {'B': 'ub', 'H': 'sh', 'W': 'sw'}                          # default type of the B/H/W opcodes
GPRS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14]             # register-mode registers (not %psw, not 15)
RNAME = ['r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'fp', 'ap', 'psw', 'sp', 'pcbp', 'isp', 'pc']

out = []


def emit(s=''):
    out.append(s)


def code(K):
    return TY[K][0]


def bits(K):
    return TY[K][1]


def sgn(K):
    return TY[K][2]


def mask(b):
    return (1 << b) - 1


def ext(K, src):
    b = bits(K)
    if b == 32:
        return src
    return f"{'sext' if sgn(K) else 'zext'}({src}:{b // 8})"


def extload(K, addr):
    b = bits(K)
    if b == 32:
        return f'*:4 {addr}'
    return f"{'sext' if sgn(K) else 'zext'}(*:{b // 8} {addr})"


def blk(lines, ind='  '):
    emit('{')
    for l in lines:
        emit(ind + l)
    emit('}')


def act(*parts):
    p = [x.strip() for x in parts if x and x.strip()]
    return '[ ' + ' '.join(p) + ' ]' if p else ''


def ctor(table, disp, pat, ac, body):
    emit(f"{table}: {disp} is {pat} {ac}".rstrip())
    blk(body)


# --------------------------------------------------------------------------------------------------
# Memory addressing modes: every mode yields the effective address in local `a`
# --------------------------------------------------------------------------------------------------
MEM = []
W_ACT = "val = wd_b0 | (wd_b1 << 8) | (wd_b2 << 16) | (wd_b3 << 24);"
W_SACT = "sval = wd_b0 | (wd_b1 << 8) | (wd_b2 << 16) | (wd_b3s << 24);"
W_TAIL = "; wd_b0 & wd_b1 & wd_b2 & wd_b3 & wd_b3s"
H_SACT = "sval = hd_lo | (hd_his << 8);"
H_TAIL = "; hd_lo & hd_hi & hd_his"


def build_modes():
    MEM.append(dict(id='m5', pat='dm=5 & dr & drn!=11 & drn!=15', act='', disp='"("^"%"^dr^")"',
                    addr=['local a:4 = dr;']))
    MEM.append(dict(id='m6', pat='dm=6 & doff & drn!=15', act='', disp='doff^"(%fp)"',
                    addr=['local a:4 = fp + doff;']))
    MEM.append(dict(id='m7', pat='dm=7 & doff & drn!=15', act='', disp='doff^"(%ap)"',
                    addr=['local a:4 = ap + doff;']))
    # displayed value of a signed displacement is signed (-0x10(%r1)); the unsigned token view is not needed
    MEM.append(dict(id='m7a', pat='dm=7 & drn=15' + W_TAIL, act=W_ACT, disp='"$"^val', addr=['local a:4 = val;']))
    for mode, kind, deferred in ((8, 'w', False), (9, 'w', True), (10, 'h', False), (11, 'h', True),
                                 (12, 'b', False), (13, 'b', True)):
        ac, tail = {'w': (W_SACT, W_TAIL), 'h': (H_SACT, H_TAIL), 'b': ('', '; bds')}[kind]
        dv = 'sval' if kind != 'b' else 'bds'
        for pc in (False, True):
            if pc:
                pat, base, disp = f'dm={mode} & drn=15' + tail, 'inst_start', f'{dv}^"(%pc)"'
            else:
                pat, base, disp = (f'dm={mode} & dr & drn!=11 & drn!=15' + tail, 'dr',
                                   f'{dv}^"("^"%"^dr^")"')
            if deferred:
                disp = '"*"^' + disp
                addr = [f'local p:4 = {base} + {dv};', 'local a:4 = *:4 p;']
            else:
                addr = [f'local a:4 = {base} + {dv};']
            MEM.append(dict(id=f'm{mode}{"p" if pc else ""}', pat=pat, act=ac, disp=disp, addr=addr, dv=dv,
                            pcdirect=(pc and not deferred), kind=kind))
    MEM.append(dict(id='m14a', pat='dm=14 & drn=15' + W_TAIL, act=W_ACT, disp='"*$"^val',
                    addr=['local p:4 = val;', 'local a:4 = *:4 p;']))


# --------------------------------------------------------------------------------------------------
# Source tables
# --------------------------------------------------------------------------------------------------
def rv_entries(K, extra=''):
    """Constructors of the value table for effective type K: (display, pattern, action, body)."""
    b, s = bits(K), sgn(K)
    ents = [
        ('"&"^dlit', f'et = {code(K)} & (dm=0 | dm=1 | dm=2 | dm=3) & dlit', act(extra), ['export *[const]:4 dlit;']),
        ('"&"^dlits', f'et = {code(K)} & dm=15 & dlits', act(extra), ['export *[const]:4 dlits;']),
    ]
    for n in GPRS:
        ents.append(('"%"^dr', f'et = {code(K)} & dm=4 & dr & drn={n}', act(extra),
                     [f'local v:4 = {ext(K, RNAME[n])};', 'export v;']))
    ents.append(('"%psw"', f'et = {code(K)} & dm=4 & drn=11', act(extra, 'spsw = 1;'),
                 ['local v:4 = 0;', 'pswget(v);'] + ([f'v = {ext(K, "v")};'] if b < 32 else []) + ['export v;']))
    X = 'sext' if s else 'zext'
    ents += [
        ('"&"^val', f'et = {code(K)} & dm=4 & drn=15' + W_TAIL, act(W_ACT, extra), ['export *[const]:4 val;']),
        ('"&"^val', f'et = {code(K)} & dm=5 & drn=15' + H_TAIL,
         act('val = hd_lo | (hd_hi << 8);', extra),
         ['local t:2 = val:2;', f'local v:4 = {X}(t);', 'export v;']),
        ('"&"^bd', f'et = {code(K)} & dm=6 & drn=15 ; bd', act(extra),
         ['local t:1 = bd:1;', f'local v:4 = {X}(t);', 'export v;']),
    ]
    for m in MEM:
        ents.append((m['disp'], f'et = {code(K)} & ' + m['pat'], act(m['act'], extra),
                     m['addr'] + [f'local v:4 = {extload(K, "a")};', 'export v;']))
    return ents


def gen_src_tables():
    for K in TY:
        for (disp, pat, ac, body) in rv_entries(K):
            ctor('rv', disp, pat, ac, body)
    emit()
    for role in 'abc':
        tab = f's{role}'
        # the first operand can only have the opcode's default type (ub, sh, sw) unless it carries a prefix
        for K in (('ub', 'sh', 'sw') if role == 'a' else TY):
            extra = {'a': f'ota = {int(sgn(K))};', 'b': f'otb = {int(sgn(K))};', 'c': ''}[role]
            for (disp, pat, ac, body) in rv_entries(K, extra):
                ctor(tab, disp, pat, ac, body)
        for K in TY:
            extra = {'a': f'ota = {int(sgn(K))};', 'b': f'otb = {int(sgn(K))};', 'c': ''}[role]
            ctor(tab, f'"{TY[K][3]}"^rv', f'dm=14 & drn={PFX[K]} ; rv', act(f'et = {code(K)};', extra), ['export rv;'])
        emit()


# --------------------------------------------------------------------------------------------------
# Destination tables
# --------------------------------------------------------------------------------------------------
def dst_entries(K, rmw, mem_only=False, reg_ok=True):
    b, s = bits(K), sgn(K)
    ctxb = f'det = {code(K)};'
    ents = []
    if not mem_only:
        for n in GPRS:
            body = ([f'local o:4 = {ext(K, RNAME[n])};', 'export o;'] if rmw else [])
            ents.append(('"%"^dr', f'et = {code(K)} & dm=4 & dr & drn={n}', act(f'kd = 1; dn = {n};', ctxb), body))
        body = []
        if rmw:
            body = ['local o:4 = 0;', 'pswget(o);'] + ([f'o = {ext(K, "o")};'] if b < 32 else []) + ['export o;']
        ents.append(('"%psw"', f'et = {code(K)} & dm=4 & drn=11', act('kd = 2;', ctxb), body))
    for m in MEM:
        body = m['addr'] + ['DA = a;']
        if rmw:
            body += [f'local o:4 = {extload(K, "a")};', 'export o;']
        ents.append((m['disp'], f'et = {code(K)} & ' + m['pat'], act(m['act'], 'kd = 3;', ctxb), body))
    return ents


def gen_src0_table():
    # PUSHW: word source, no type prefix allowed
    # (the common pattern et = 5 of this table is tested when the instruction is matched, before the
    # instruction has set its default type: the processor spec makes sword the default context value)
    for (disp, pat, ac, body) in rv_entries('sw'):
        ctor('sa0', disp, pat, ac, body)
    emit()


def gen_dst_tables():
    for rmw, pre in ((False, 'dwr'), (True, 'dmod')):
        for K in TY:
            for (disp, pat, ac, body) in dst_entries(K, rmw):
                ctor(pre + 'x', disp, pat, ac, body)
        emit()
        for K in TY:
            for (disp, pat, ac, body) in dst_entries(K, rmw):
                ctor(pre, disp, pat, ac, body)
        for K in TY:
            ctor(pre, f'"{TY[K][3]}"^{pre}x', f'dm=14 & drn={PFX[K]} ; {pre}x', act(f'et = {code(K)};'),
                 ['export %sx;' % pre] if rmw else [])
        emit()
    # no-prefix variants: POPW (register, %psw or memory) and the memory-only SWAP
    for (disp, pat, ac, body) in dst_entries('sw', False):
        ctor('dwr0', disp, pat, ac, body)
    emit()
    for K in ('ub', 'sh', 'sw'):
        for (disp, pat, ac, body) in dst_entries(K, True, mem_only=True):
            ctor('dmod0', disp, pat, ac, body)
    emit()
    # commit: store DV into the destination named by the context
    for n in GPRS:
        ctor('commit', '', f'kd = 1 & dn = {n}', '', [f'{RNAME[n]} = DV;'])
    ctor('commit', '', 'kd = 2', '', ['pswput(DV);'])
    ctor('commit', '', 'kd = 3 & (det = 0 | det = 1)', '', ['*:1 DA = DV:1;'])
    ctor('commit', '', 'kd = 3 & (det = 2 | det = 3)', '', ['*:2 DA = DV:2;'])
    ctor('commit', '', 'kd = 3 & (det = 4 | det = 5)', '', ['*:4 DA = DV;'])
    emit()


def gen_ea_tables():
    for name in ('ea', 'ea1', 'ea2'):
        for m in MEM:
            ctor(name, m['disp'], m['pat'], act(m['act']), m['addr'] + ['export a;'])
        emit()
    # address operand that may carry a {type} prefix (MOVAW / MOVTRW source): the type is meaningless for an
    # address but stays in force for the destination
    for m in MEM:
        ctor('eax', m['disp'], m['pat'], act(m['act']), m['addr'] + ['export a;'])
    for K in TY:
        ctor('eax', f'"{TY[K][3]}"^ea', f'dm=14 & drn={PFX[K]} ; ea', act(f'et = {code(K)};'), ['export ea;'])
    emit()


# --------------------------------------------------------------------------------------------------
# Condition-code tables.  Inputs: FA, FB (operands), DV (32-bit result); keyed on the destination type
# `det`.  When %psw is the destination (kd=2) the flags were loaded from the result by `commit`; when %psw
# is a source (spsw=1) the flags are unaffected.
# --------------------------------------------------------------------------------------------------
def nzout(K, r='res'):
    n = bits(K) // 8
    if n == 4:
        return [f'NF = ({r} s< 0);', f'ZF = ({r} == 0);']
    return [f'NF = ({r}:{n} s< 0);', f'ZF = ({r}:{n} == 0);']


def vfit(K, r='res'):
    b = bits(K)
    if b == 32:
        return ['VF = 0;']
    n = b // 8
    if sgn(K):
        return [f'local fit:4 = sext({r}:{n});', f'VF = (fit != {r});']
    return [f'VF = (({r} & {(~mask(b)) & 0xffffffff:#x}) != 0);']


def ovf64(K, r):
    """V from the infinite-precision 64-bit result r (a varnode name): does it fit the destination type?"""
    b = bits(K)
    if sgn(K):
        return [f'local tb:8 = {r} + {1 << (b - 1):#x};', f'VF = ((tb >> {b}) != 0);']
    return [f'VF = (({r} >> {b}) != 0);']


def x64(K, v):
    return f"{'sext' if sgn(K) else 'zext'}({v})"


def f_logic(K):
    return ['local res:4 = DV;'] + nzout(K) + ['CF = 0;'] + vfit(K)


def f_nz0(K):
    return ['local res:4 = DV;'] + nzout(K) + ['CF = 0;', 'VF = 0;']


def f_add(K):
    b = bits(K)
    ln = ['local a:4 = FA;', 'local b:4 = FB;', f'local xa:8 = {x64(K, "a")};', f'local xb:8 = {x64(K, "b")};',
          'local r:8 = xa + xb;', 'NF = (r s< 0);', 'ZF = (r == 0);'] + ovf64(K, 'r')
    m = mask(b)
    ln += [f'local ma:8 = zext(a & {m:#x});', f'local mb:8 = zext(b & {m:#x});', 'local s:8 = ma + mb;',
           f'CF = ((s >> {b}) != 0);']
    return ln


def f_sub(K):
    b = bits(K)
    ln = ['local a:4 = FA;', 'local b:4 = FB;', f'local xa:8 = {x64(K, "a")};', f'local xb:8 = {x64(K, "b")};',
          'local r:8 = xb - xa;', 'NF = (r s< 0);', 'ZF = (r == 0);'] + ovf64(K, 'r')
    m = mask(b)
    ln += [f'CF = ((b & {m:#x}) < (a & {m:#x}));']
    return ln


def f_mul(K):
    ln = ['local a:4 = FA;', 'local b:4 = FB;', f'local xa:8 = {x64(K, "a")};', f'local xb:8 = {x64(K, "b")};',
          'local r:8 = xa * xb;', 'NF = (r s< 0);', 'ZF = (r == 0);', 'CF = 0;'] + ovf64(K, 'r')
    return ln


def f_mneg(K):
    b = bits(K)
    m = mask(b)
    return (['local a:4 = FA;', 'local res:4 = DV;', f'local xa:8 = {x64(K, "a")};', 'local r:8 = 0 - xa;'] +
            nzout(K) + [f'CF = ((a & {m:#x}) != 0);'] + ovf64(K, 'r'))


def flag_table(name, fn):
    """Emit a flag table: per destination type, plus the %psw exemptions."""
    ctor(name, '', 'kd = 2', '', ['local nf:1 = 0;'])
    ctor(name, '', 'kd != 2 & spsw = 1', '', ['local nf:1 = 0;'])
    for K in TY:
        ctor(name, '', f'kd != 2 & spsw = 0 & det = {code(K)}', '', fn(K))


def divmod_tables():
    """DIV / MOD compute their result and flags together.  The division is signed only when both operand
    types are signed (as in SIMH), otherwise unsigned on the 32-bit extended values."""
    for opn, sop, uop in (('div', 's/', '/'), ('mod', 's%', '%')):
        for suffix in ('', '2'):     # 3-address: operand b is a source;  2-address: operand b is the destination
            name = f'{opn}op{suffix}'
            for signed in (True, False):
                x = 'sext' if signed else 'zext'
                op = sop if signed else uop
                comp = ['local a:4 = FA;', 'local b:4 = FB;', f'local xa:8 = {x}(a);', f'local xb:8 = {x}(b);',
                        f'local r:8 = xb {op} xa;', 'DV = r:4;']
                # context condition selecting this mode (without the destination type)
                if suffix == '':
                    cond = 'ota = 1 & otb = 1' if signed else '(ota = 0 | otb = 0)'
                    conds = {K: cond for K in TY}
                else:
                    conds = {}
                    for K in TY:
                        if signed and sgn(K):
                            conds[K] = 'ota = 1'
                        elif not signed:
                            conds[K] = 'ota = 0' if sgn(K) else None   # unsigned destination: always unsigned
                # exemptions (no flag update): one per mode
                for ex in ('kd = 2', 'kd != 2 & spsw = 1'):
                    if suffix == '':
                        ctor(name, '', f'{ex} & {cond}', '', comp)
                    else:
                        # 2-address: the mode also depends on the destination signedness
                        for K in TY:
                            c = conds.get(K)
                            if c is None and not (not signed and not sgn(K)):
                                continue
                            pc = f'{ex} & det = {code(K)}' + (f' & {c}' if c else '')
                            ctor(name, '', pc, '', comp)
                for K in TY:
                    c = conds.get(K)
                    if suffix == '2' and c is None and not (not signed and not sgn(K)):
                        continue
                    pc = f'kd != 2 & spsw = 0 & det = {code(K)}' + (f' & {c}' if c else '')
                    ctor(name, '', pc, '', comp + ['NF = (r s< 0);', 'ZF = (r == 0);', 'CF = 0;'] + ovf64(K, 'r'))
    emit()


def gen_flag_tables():
    for name, fn in (('fl_logic', f_logic), ('fl_nz0', f_nz0), ('fl_add', f_add), ('fl_sub', f_sub),
                     ('fl_mul', f_mul), ('fl_mneg', f_mneg)):
        flag_table(name, fn)
        emit()
    divmod_tables()


# --------------------------------------------------------------------------------------------------
# Exceptions / gates (p-code line lists)
# --------------------------------------------------------------------------------------------------
def gate_enter(l2):
    """cpu_perform_gate: l2 = address of the second-level table entry."""
    return [
        f'local np:4 = *:4 {l2};',
        'np = (np & 0xfffe1880) | ((psw & 0x1800) >> 2) | (psw & 0x1e000) | (psw & 0x100) | 0x3f;',
        f'local npc:4 = *:4 ({l2} + 4);',
        'pswset(np);',
        'sp = sp + 8;',
        'call [npc];',
    ]


def exc_normal(isc, retexpr):
    """On-normal-exception microsequence: push return address and PSW, enter through the gate table."""
    return [
        f'psw = (psw & 0xffffff80) | {(isc << 3) | 3:#x};',
        f'*:4 sp = {retexpr};',
        'local pv:4 = 0;', 'pswget(pv);', '*:4 (sp + 4) = pv;',
        'local g1:4 = 0;', 'local g2:4 = *:4 g1;', f'g2 = g2 + {isc << 3};',
    ] + gate_enter('g2')


# --------------------------------------------------------------------------------------------------
# Instructions
# --------------------------------------------------------------------------------------------------
def ins(mnem, operands, pat, body, ctx=''):
    full = f'{pat} {act(ctx)}'.rstrip()
    emit(f':{mnem} {operands} is {full}' if operands else f':{mnem} is {full}')
    blk(body)


def divzero_check():
    # integer zero-divide exception (ISC 0): enter the handler, then leave the instruction
    return ['if (a != 0) goto <divok>;'] + exc_normal(0, 'inst_start') + ['goto <excend>;', '<divok>']


def alu2(name, codes, flt, compute, mnemsfx='2', pre_a=False, extra='', divzero=False):
    """read-modify-write: a = src, b = old dst."""
    for T, opc in codes.items():
        body = ['local a:4 = sa;', 'local b:4 = dmod;', 'FA = a;', 'FB = b;']
        if divzero:
            body += divzero_check()
        body += compute + ['build commit;'] + ([] if flt.startswith(('div', 'mod')) else [f'build {flt};'])
        if divzero:
            body.append('<excend>')
        ins(f'{name}{T}{mnemsfx}', 'sa,dmod', f'op={opc:#04x}; sa; dmod; commit; {flt}{extra}', body,
            f'et = {code(DEFT[T])};')
    emit()


def alu3(name, codes, flt, compute, mnemsfx='3', extra='', divzero=False):
    for T, opc in codes.items():
        body = ['local a:4 = sa;', 'local b:4 = sb;', 'build dwr;', 'FA = a;', 'FB = b;']
        if divzero:
            body += divzero_check()
        body += compute + ['build commit;'] + ([] if flt.startswith(('div', 'mod')) else [f'build {flt};'])
        if divzero:
            body.append('<excend>')
        ins(f'{name}{T}{mnemsfx}', 'sa,sb,dwr', f'op={opc:#04x}; sa; sb; dwr; commit; {flt}{extra}', body,
            f'et = {code(DEFT[T])};')
    emit()


def gen_alu():
    simple = (
        ('ADD', (0x9c, 0x9e, 0x9f), (0xdc, 0xde, 0xdf), 'fl_add', ['DV = a + b;']),
        ('SUB', (0xbc, 0xbe, 0xbf), (0xfc, 0xfe, 0xff), 'fl_sub', ['DV = b - a;']),
        ('MUL', (0xa8, 0xaa, 0xab), (0xe8, 0xea, 0xeb), 'fl_mul', ['DV = a * b;']),
        ('OR', (0xb0, 0xb2, 0xb3), (0xf0, 0xf2, 0xf3), 'fl_logic', ['DV = a | b;']),
        ('XOR', (0xb4, 0xb6, 0xb7), (0xf4, 0xf6, 0xf7), 'fl_logic', ['DV = a ^ b;']),
        ('AND', (0xb8, 0xba, 0xbb), (0xf8, 0xfa, 0xfb), 'fl_logic', ['DV = a & b;']),
    )
    for name, c2, c3, flt, comp in simple:
        alu2(name, dict(zip('WHB', c2)), flt, comp)
        alu3(name, dict(zip('WHB', c3)), flt, comp)
    for name, c2, c3 in (('DIV', (0xac, 0xae, 0xaf), (0xec, 0xee, 0xef)), ('MOD', (0xa4, 0xa6, 0xa7), (0xe4, 0xe6, 0xe7))):
        o = name.lower() + 'op'
        alu2(name, dict(zip('WHB', c2)), o + '2', [f'build {o}2;'], divzero=True)
        alu3(name, dict(zip('WHB', c3)), o, [f'build {o};'], divzero=True)
    # shifts / rotate: a = count, b = source
    alu3('ALS', {'W': 0xc0}, 'fl_logic',
         ['local n:4 = a & 0x1f;', 'DV = (b & 0x80000000) | ((b << n) & 0x7fffffff);'])
    alu3('LLS', {'W': 0xd0, 'H': 0xd2, 'B': 0xd3}, 'fl_logic', ['local n:4 = a & 0x1f;', 'DV = b << n;'])
    alu3('LRS', {'W': 0xd4}, 'fl_logic', ['local n:4 = a & 0x1f;', 'DV = b >> n;'])
    alu3('ROT', {'W': 0xd8}, 'fl_logic', ['local n:4 = a & 0x1f;', 'local m:4 = 32 - n;', 'DV = (b >> n) | (b << m);'],
         mnemsfx='')
    for T, opc in (('W', 0xc4), ('H', 0xc6), ('B', 0xc7)):
        comp = ['local n:4 = a & 0x1f;']
        if T == 'W':
            comp.append('DV = b s>> n;')
        else:
            nb = 2 if T == 'H' else 1
            comp += [f'local sv:4 = sext(b:{nb});', 'local rs:4 = sv s>> n;']
            comp.append('DV = rs & 0xff;' if T == 'B' else 'DV = rs;')
        ins(f'ARS{T}3', 'sa,sb,dwr', f'op={opc:#04x}; sa; sb; dwr; commit; fl_nz0',
            ['local a:4 = sa;', 'local b:4 = sb;', 'build dwr;'] + comp + ['build commit;', 'build fl_nz0;'],
            f'et = {code(DEFT[T])};')
    emit()
    for name, codes, flt, comp in (
            ('MCOM', {'W': 0x88, 'H': 0x8a, 'B': 0x8b}, 'fl_logic', ['DV = ~a;']),
            ('MNEG', {'W': 0x8c, 'H': 0x8e, 'B': 0x8f}, 'fl_mneg', ['DV = 0 - a;'])):
        for T, opc in codes.items():
            ins(f'{name}{T}', 'sa,dwr', f'op={opc:#04x}; sa; dwr; commit; {flt}',
                ['local a:4 = sa;', 'build dwr;', 'FA = a;'] + comp + ['build commit;', f'build {flt};'],
                f'et = {code(DEFT[T])};')
        emit()
    for T, opc in (('W', 0x84), ('H', 0x86), ('B', 0x87)):
        ins(f'MOV{T}', 'sa,dwr', f'op={opc:#04x}; sa; dwr; commit; fl_logic',
            ['local a:4 = sa;', 'build dwr;', 'DV = a;', 'build commit;', 'build fl_logic;'], f'et = {code(DEFT[T])};')
    emit()
    for T, opc in (('W', 0x80), ('H', 0x82), ('B', 0x83)):
        ins(f'CLR{T}', 'dwr', f'op={opc:#04x}; dwr; commit',
            ['build dwr;', 'DV = 0;', 'build commit;', 'NF = 0;', 'ZF = 1;', 'CF = 0;', 'VF = 0;'],
            f'et = {code(DEFT[T])};')
    for name, codes, flt, comp in (('INC', {'W': 0x90, 'H': 0x92, 'B': 0x93}, 'fl_add', 'DV = b + 1;'),
                                   ('DEC', {'W': 0x94, 'H': 0x96, 'B': 0x97}, 'fl_sub', 'DV = b - 1;')):
        for T, opc in codes.items():
            ins(f'{name}{T}', 'dmod', f'op={opc:#04x}; dmod; commit; {flt}',
                ['local b:4 = dmod;', 'FA = 1;', 'FB = b;', comp, 'build commit;', f'build {flt};'],
                f'et = {code(DEFT[T])};')
    emit()
    # bit fields: INSF a = width, b = offset, c = source, destination read-modify-write; EXTF write only
    for T, (insf, extf) in (('W', (0xc8, 0xcc)), ('H', (0xca, 0xce)), ('B', (0xcb, 0xcf))):
        common = ['local w:4 = (a & 0x1f) + 1;', 'local o:4 = b & 0x1f;', 'local m:4 = 0xffffffff >> (32 - w);',
                  'local ro:4 = 32 - o;']
        body = ['local a:4 = sa;', 'local b:4 = sb;', 'local s:4 = sc;', 'local d:4 = dmod;', 'FA = a;', 'FB = b;', 'build wmask;'] + common + [
            'local fm:4 = ((m << o) | (m >> ro)) & WM;', 'local ins:4 = (((s & m) << o) | ((s & m) >> ro)) & WM;',
            'DV = (d & ~fm) | ins;', 'build commit;', 'build fl_insf;']
        ins(f'INSF{T}', 'sa,sb,sc,dmod', f'op={insf:#04x}; sa; sb; sc; dmod; commit; wmask; fl_insf', body, f'et = {code(DEFT[T])};')
        body = ['local a:4 = sa;', 'local b:4 = sb;', 'local s:4 = sc;', 'build dwr;'] + common + [
            'local rs:4 = (s >> o) | (s << ro);', 'DV = rs & m;', 'build commit;', 'build fl_logic;']
        ins(f'EXTF{T}', 'sa,sb,sc,dwr', f'op={extf:#04x}; sa; sb; sc; dwr; commit; fl_logic', body, f'et = {code(DEFT[T])};')
    emit()


def gen_wmask():
    # WM := all-ones mask of the destination width (INSF)
    ctor('wmask', '', 'det = 0 | det = 1', '', ['WM = 0xff;'])
    ctor('wmask', '', 'det = 2 | det = 3', '', ['WM = 0xffff;'])
    ctor('wmask', '', 'det = 4 | det = 5', '', ['WM = 0xffffffff;'])
    emit()


def gen_insf_flags():
    # INSF: V when the field extends beyond a byte / halfword destination; N, Z from the output
    def fn(K):
        b = bits(K)
        ln = ['local res:4 = DV;'] + nzout(K) + ['CF = 0;']
        if b == 32:
            ln.append('VF = 0;')
        else:
            ln += ['local a:4 = FA;', 'local b:4 = FB;', 'local w:4 = (a & 0x1f) + 1;', 'local o:4 = b & 0x1f;',
                   'local m:4 = 0xffffffff >> (32 - w);', 'local ro:4 = 32 - o;',
                   'local fm:4 = (m << o) | (m >> ro);', f'VF = ((fm & {(~mask(b)) & 0xffffffff:#x}) != 0);']
        return ln
    flag_table('fl_insf', fn)
    emit()


def gen_misc_flag_tables():
    # TST / BIT / CMP / PUSHW flag tables: no destination, so only the %psw-source exemption applies
    ctor('fl_tst', '', 'spsw = 1', '', ['local nf:1 = 0;'])
    ctor('fl_tst', '', 'spsw = 0', '', ['local a:4 = FA;', 'NF = (a s< 0);', 'ZF = (a == 0);', 'CF = 0;', 'VF = 0;'])
    ctor('fl_bit', '', 'spsw = 1', '', ['local nf:1 = 0;'])
    ctor('fl_bit', '', 'spsw = 0', '', ['local c:4 = DV;', 'NF = (c s< 0);', 'ZF = (c == 0);', 'CF = 0;', 'VF = 0;'])
    ctor('fl_cmp', '', 'spsw = 1', '', ['local nf:1 = 0;'])
    ctor('fl_cmp', '', 'spsw = 0', '', ['local a:4 = FA;', 'local b:4 = FB;', 'NF = (b s< a);', 'ZF = (b == a);',
                                         'CF = (b < a);', 'VF = 0;'])
    ctor('fl_pushw', '', 'spsw = 1', '', ['local nf:1 = 0;'])
    ctor('fl_pushw', '', 'spsw = 0', '', ['local a:4 = FA;', 'NF = (a s< 0);', 'ZF = (a == 0);', 'CF = 0;', 'VF = 0;'])
    emit()
    ctor('fl_swap', '', 'spsw = 0', '', ['NF = (r0 s< 0);', 'ZF = (r0 == 0);', 'CF = 0;', 'VF = 0;'])
    emit()


def gen_tst_cmp_stack():
    for T, (tst, bit, cmp_) in (('W', (0x28, 0x38, 0x3c)), ('H', (0x2a, 0x3a, 0x3e)), ('B', (0x2b, 0x3b, 0x3f))):
        k = f'et = {code(DEFT[T])};'
        ins(f'TST{T}', 'sa', f'op={tst:#04x}; sa; fl_tst', ['local a:4 = sa;', 'FA = a;', 'build fl_tst;'], k)
        ins(f'BIT{T}', 'sa,sb', f'op={bit:#04x}; sa; sb; fl_bit',
            ['local a:4 = sa;', 'local b:4 = sb;', 'DV = a & b;', 'build fl_bit;'], k)
        ins(f'CMP{T}', 'sa,sb', f'op={cmp_:#04x}; sa; sb; fl_cmp',
            ['local a:4 = sa;', 'local b:4 = sb;', 'FA = a;', 'FB = b;', 'build fl_cmp;'], k)
    emit()
    ins('PUSHW', 'sa0', 'op=0xa0; sa0; fl_pushw',
        ['local a:4 = sa0;', '*:4 sp = a;', 'sp = sp + 4;', 'FA = a;', 'build fl_pushw;'], 'et = 5;')
    ins('PUSHAW', 'ea', 'op=0xe0; ea', ['local a:4 = ea;', '*:4 sp = a;', 'sp = sp + 4;'] +
        ['NF = (a s< 0);', 'ZF = (a == 0);', 'CF = 0;', 'VF = 0;'])
    ins('POPW', 'dwr0', 'op=0x20; dwr0; commit; fl_nz0',
        ['build dwr0;', 'local a:4 = *:4 (sp - 4);', 'DV = a;', 'build commit;', 'sp = sp - 4;', 'build fl_nz0;'], 'et = 5;')
    emit()
    for n in range(0, 10):      # the manual allows %r0 .. %r9 (%fp: save only the old %fp)
        nm = RNAME[n]
        ins('SAVE', f'"%{nm}"', f'op=0x10; dm=4 & drn={n}',
            ['*:4 sp = fp;'] + [f'*:4 (sp + {4 * (i + 1)}) = {r};' for i, r in enumerate(RNAME[n:9] if n < 9 else [])] +
            ['sp = sp + 28;', 'fp = sp;'])
        ins('RESTORE', f'"%{nm}"', f'op=0x18; dm=4 & drn={n}',
            ['local nsp:4 = fp - 28;', 'local ofp:4 = *:4 nsp;', 'local c:4 = fp - 24;'] +
            [f'{r} = *:4 (c + {4 * i});' for i, r in enumerate(RNAME[n:9] if n < 9 else [])] + ['fp = ofp;', 'sp = nsp;'])
    emit()
    for T, opc in (('W', 0x1c), ('H', 0x1e), ('B', 0x1f)):
        ins(f'SWAP{T}I', 'dmod0', f'op={opc:#04x}; dmod0; commit; fl_swap',
            ['local old:4 = dmod0;', 'DV = r0;', 'build commit;', 'r0 = old;', 'build fl_swap;'], f'et = {code(DEFT[T])};')
    emit()
    for name, opc, tr in (('MOVAW', 0x04, False), ('MOVTRW', 0x0c, True)):
        ins(name, 'eax,dwr', f'op={opc:#04x}; eax; dwr; commit; fl_nz0',
            ['local a:4 = eax;', 'build dwr;', 'DV = a;' if not tr else 'DV = mmu_translate(a);', 'build commit;',
             'build fl_nz0;'], 'et = 5;')
    emit()


COND = [  # op25: (branch mnemonic stem, return mnemonic, expression)
    (0, 'GE', 'GEQ', '(NF == 0) || (ZF == 1)'),
    (1, 'G', 'GTR', '(NF == 0) && (ZF == 0)'),
    (2, 'L', 'LSS', '(NF == 1) && (ZF == 0)'),
    (3, 'LE', 'LEQ', '(NF == 1) || (ZF == 1)'),
    (4, 'GEU', 'GEQU', 'CF == 0'),
    (5, 'GU', 'GTRU', '(CF == 0) && (ZF == 0)'),
    (6, 'LU', 'LSSU', 'CF == 1'),
    (7, 'LEU', 'LEQU', '(CF == 1) || (ZF == 1)'),
    (8, 'VC', 'VC', 'VF == 0'),
    (9, 'NE', 'NEQU', 'ZF == 0'),     # 0x66 / 0x67: the manual lists them as BNEH / BNEB too
    (10, 'VS', 'VS', 'VF == 1'),
    (11, 'E', 'EQLU', 'ZF == 1'),     # 0x6e / 0x6f: BEH / BEB
    (13, 'NE', 'NEQ', 'ZF == 0'),
    (15, 'E', 'EQL', 'ZF == 1'),
]


def jump_table(name, kind):
    """Control-flow target tables (kind: jmp, jsb, call).  The tail of the instruction (push, call, jump) is
    part of the constructor so that absolute / pc-relative targets are direct branches."""
    def tail(stmt):
        if kind == 'jmp':
            return [stmt]
        push = ['*:4 sp = inst_next;', 'sp = sp + 4;'] if kind == 'jsb' else \
               ['*:4 (sp + 4) = ap;', '*:4 sp = inst_next;', 'sp = sp + 8;', 'ap = NAP;']
        return push + [stmt]

    op = 'goto' if kind == 'jmp' else 'call'
    for m in MEM:
        if m['id'] == 'm7a':
            ctor(name, 'abs32', 'dm=7 & drn=15 ; abs32', '', tail(f'{op} abs32;'))
        elif m.get('pcdirect'):
            sub = {'w': 'pcw32', 'h': 'pch16', 'b': 'pcb8'}[m['kind']]
            ctor(name, sub, f'dm={m["id"][1:].rstrip("p")} & drn=15 ; {sub}', '', tail(f'{op} {sub};'))
        else:
            ctor(name, m['disp'], m['pat'], act(m['act']), m['addr'] + ['local t:4 = a;'] + tail(f'{op} [t];'))
    emit()


def gen_branches():
    for slot, br, rt, cond in COND:
        base = 0x40 + 4 * slot
        ins(f'R{rt}', '', f'op={base:#04x}', [f'if (!({cond})) goto inst_next;', 'sp = sp - 4;', 'local ra:4 = *:4 sp;', 'return [ra];'])
        ins(f'B{br}H', 'd16', f'op={base + 2:#04x}; d16', [f'if ({cond}) goto d16;'])
        ins(f'B{br}B', 'd8', f'op={base + 3:#04x}; d8', [f'if ({cond}) goto d8;'])
    ins('BRH', 'd16', 'op=0x7a; d16', ['goto d16;'])
    ins('BRB', 'd8', 'op=0x7b; d8', ['goto d8;'])
    ins('BSBH', 'd16', 'op=0x36; d16', ['*:4 sp = inst_next;', 'sp = sp + 4;', 'call d16;'])
    ins('BSBB', 'd8', 'op=0x37; d8', ['*:4 sp = inst_next;', 'sp = sp + 4;', 'call d8;'])
    ins('RSB', '', 'op=0x78', ['sp = sp - 4;', 'local ra:4 = *:4 sp;', 'return [ra];'])
    ins('RET', '', 'op=0x08', ['local nsp:4 = ap;', 'local oap:4 = *:4 (sp - 4);', 'local ra:4 = *:4 (sp - 8);',
                              'ap = oap;', 'sp = nsp;', 'return [ra];'])
    ins('NOP', '', 'op=0x70', ['local nop:1 = 0;'])
    ins('NOP2', 'bd', 'op=0x73; bd', ['local nop:1 = 0;'])
    emit(':NOP3 nv is op=0x72; hd_lo & hd_hi [ nv = hd_lo | (hd_hi << 8); ]')
    blk(['local nop:1 = 0;'])
    jump_table('jmp_in', 'jmp')
    # JMP accepts a {type} prefix (meaningless for an address)
    ctor('jmp_t', 'jmp_in', 'jmp_in', '', ['build jmp_in;'])
    for K in TY:
        ctor('jmp_t', f'"{TY[K][3]}"^jmp_in', f'dm=14 & drn={PFX[K]} ; jmp_in', '', ['build jmp_in;'])
    emit()
    jump_table('jsb_t', 'jsb')
    jump_table('call_t', 'call')
    ins('JMP', 'jmp_t', 'op=0x24; jmp_t', ['build jmp_t;'])
    ins('JSB', 'jsb_t', 'op=0x34; jsb_t', ['build jsb_t;'])
    ins('CALL', 'ea1,call_t', 'op=0x2c; ea1; call_t', ['NAP = ea1;', 'build call_t;'])
    emit()


def gen_system():
    ins('BPT', '', 'op=0x2e', exc_normal(14, 'inst_next'))
    ins('EXTOP', 'bd', 'op=0x14; bd', exc_normal(3, 'inst_start'))
    ins('WAIT', '', 'op=0x2f', ['wait_for_interrupt();'])
    ins('CFLUSH', '', 'op=0x27', ['cache_flush();'])
    ins('MVERNO', '', 'op=0x30; op2=0x09', ['r0 = 0x1a;'])
    ins('ENBVJMP', '', 'op=0x30; op2=0x0d', ['mmu_enable();', 'goto [r0];'])
    ins('DISVJMP', '', 'op=0x30; op2=0x13', ['mmu_disable();', 'goto [r0];'])
    ins('INTACK', '', 'op=0x30; op2=0x2f', ['r0 = interrupt_acknowledge();'])
    ins('MOVBLW', '', 'op=0x30; op2=0x19',
        ['<top>', 'if (r2 == 0) goto <done>;', '*:4 r1 = *:4 r0;', 'r2 = r2 - 1;', 'r0 = r0 + 4;', 'r1 = r1 + 4;',
         'goto <top>;', '<done>'])
    ins('STREND', '', 'op=0x30; op2=0x1f',
        ['<top>', 'local ch:1 = *:1 r0;', 'if (ch == 0) goto <done>;', 'r0 = r0 + 1;', 'goto <top>;', '<done>'])
    ins('STRCPY', '', 'op=0x30; op2=0x35',
        ['<top>', 'local ch:1 = *:1 r0;', '*:1 r1 = ch;', 'if (ch == 0) goto <done>;', 'r0 = r0 + 1;', 'r1 = r1 + 1;',
         'goto <top>;', '<done>'])
    ins('GATE', '', 'op=0x30; op2=0x61',
        ['*:4 sp = inst_next;', 'psw = (psw & 0xffffff80) | 0x0a;', 'local pv:4 = 0;', 'pswget(pv);', '*:4 (sp + 4) = pv;',
         'local i1:4 = r0 & 0x7c;', 'local i2:4 = r1 & 0x7ff8;', 'local g2:4 = *:4 i1;', 'g2 = g2 + i2;'] + gate_enter('g2'))
    # RETG: IPL, CFD, QIE, CD and R stay as they are now; ISC/TM/ET become 7/0/3
    ins('RETG', '', 'op=0x30; op2=0x45',
        ['local npsw:4 = *:4 (sp - 4);', 'local rpc:4 = *:4 (sp - 8);',
         'npsw = (npsw & 0xfc7e1e80) | (psw & 0x0381e100) | 0x3b;',
         'pswset(npsw);', 'sp = sp - 8;', 'return [rpc];'])
    gen_ps()
    for opc, nm, kind in ((0x02, 'SPOPRD', 'r'), (0x06, 'SPOPRT', 'r'), (0x22, 'SPOPRS', 'r'),
                          (0x13, 'SPOPWD', 'w'), (0x17, 'SPOPWT', 'w'), (0x33, 'SPOPWS', 'w'),
                          (0x03, 'SPOPD2', 'rw'), (0x07, 'SPOPT2', 'rw'), (0x23, 'SPOPS2', 'rw'),
                          (0x32, 'SPOP', '')):
        ops = {'r': ['ea1'], 'w': ['ea1'], 'rw': ['ea1', 'ea2'], '': []}[kind]
        emit(f':{nm} cid{"," if ops else ""}{",".join(ops)} is op={opc:#04x}; cop_b0 & cop_b1 & cop_b2 & cop_b3'
             + ''.join(f'; {o}' for o in ops)
             + ' [ cid = cop_b0 | (cop_b1 << 8) | (cop_b2 << 16) | (cop_b3 << 24); ]')
        if kind == '':
            blk(['local id:4 = cid;', 'coprocessor_op(id);'])
        elif kind == 'r':
            blk(['local id:4 = cid;', 'local a:4 = ea1;', 'coprocessor_read(id, a);'])
        elif kind == 'w':
            blk(['local id:4 = cid;', 'local a:4 = ea1;', 'coprocessor_write(id, a);'])
        else:
            blk(['local id:4 = cid;', 'local a:4 = ea1;', 'local b:4 = ea2;', 'coprocessor_rw(id, a, b);'])
    emit()


def cs1(a):
    return ['*:4 (pcbp + 4) = inst_next;',
            f'psw = (psw & 0xfffffeff) | ((*:4 {a}) & 0x100);',
            'local ov:4 = 0;', 'pswget(ov);', '*:4 pcbp = ov;', '*:4 (pcbp + 8) = sp;',
            'if ((psw & 0x100) == 0) goto <nor>;',
            '*:4 (pcbp + 24) = fp;', '*:4 (pcbp + 28) = r0;', '*:4 (pcbp + 32) = r1;', '*:4 (pcbp + 36) = r2;',
            '*:4 (pcbp + 40) = r3;', '*:4 (pcbp + 44) = r4;', '*:4 (pcbp + 48) = r5;', '*:4 (pcbp + 52) = r6;',
            '*:4 (pcbp + 56) = r7;', '*:4 (pcbp + 60) = r8;', '*:4 (pcbp + 20) = ap;', 'fp = pcbp + 52;',
            '<nor>']


def cs2(a, npc):
    return [f'pcbp = {a};', 'local nps:4 = *:4 pcbp;', 'nps = nps & 0xfffffffb;', 'pswset(nps);',
            f'local {npc}:4 = *:4 (pcbp + 4);', 'sp = *:4 (pcbp + 8);',
            'if ((psw & 0x80) == 0) goto <noi>;', 'psw = psw & 0xffffff7f;', 'pcbp = pcbp + 12;', '<noi>']


def cs3():
    return ['if ((psw & 0x100) == 0) goto <nob>;',
            'r0 = pcbp + 64;', 'r2 = *:4 r0;', 'r0 = r0 + 4;',
            '<outer>', 'if (r2 == 0) goto <odone>;', 'r1 = *:4 r0;', 'r0 = r0 + 4;',
            '<inner>', 'if (r2 == 0) goto <idone>;', '*:4 r1 = *:4 r0;', 'r2 = r2 - 1;', 'r0 = r0 + 4;',
            'r1 = r1 + 4;', 'goto <inner>;', '<idone>', 'r2 = *:4 r0;', 'r0 = r0 + 4;', 'goto <outer>;',
            '<odone>', 'r0 = r0 + 4;', '<nob>']


def gen_ps():
    ins('CALLPS', '', 'op=0x30; op2=0xac',
        ['local np:4 = r0;', '*:4 isp = pcbp;', 'isp = isp + 4;', 'psw = (psw & 0xffffff80) | 0x01;'] +
        cs1('np') + cs2('np', 'npc') + ['psw = (psw & 0xffffff80) | 0x3b;'] + cs3() + ['call [npc];'])
    ins('RETPS', '', 'op=0x30; op2=0xc8',
        ['isp = isp - 4;', 'local np:4 = *:4 isp;', 'local nps0:4 = *:4 np;',
         'psw = (psw & 0xfffffeff) | (nps0 & 0x100);'] + cs2('np', 'npc') + ['psw = (psw & 0xffffff80) | 0x3b;'] + cs3() +
        ['if ((psw & 0x100) == 0) goto <nor>;',
         'fp = *:4 (np + 24);', 'r0 = *:4 (np + 28);', 'r1 = *:4 (np + 32);', 'r2 = *:4 (np + 36);',
         'r3 = *:4 (np + 40);', 'r4 = *:4 (np + 44);', 'r5 = *:4 (np + 48);', 'r6 = *:4 (np + 52);',
         'r7 = *:4 (np + 56);', 'r8 = *:4 (np + 60);', 'ap = *:4 (np + 20);', '<nor>', 'return [npc];'])


# --------------------------------------------------------------------------------------------------
HEADER = r'''# WE 32100 SLEIGH specification
#
# GENERATED by tools/gen_we32100.py: edit the generator, not this file.
#
# Original module (c) fletto2 / asmlogic, MIT licence; instruction set rewritten and completed for
# Ghidra-Rare.  References: WE 32100 Microprocessor Information Manual (AT&T, 1985); the SIMH 3B2
# simulator (open-simh/simh, 3B2/3b2_cpu.c) as cross-check.

define alignment=1;

define space ram      type=ram_space      size=4 default;
define space register type=register_space size=4;

define register offset=0x0 size=4
  [ r0 r1 r2 r3 r4 r5 r6 r7 r8 fp ap psw sp pcbp isp pc ];

# Condition codes (PSW bits 18..21) are kept in separate registers so that the decompiler sees plain
# comparisons; %psw reads and writes compose / split them (pswget, pswput, pswset below).
define register offset=0x100 size=1 [ CF VF ZF NF ];

# Scratch registers: the instruction leaves its result in DV, a memory destination's address in DA, the
# operands for the flag tables in FA / FB, the CALL argument pointer in NAP, a width mask in WM.
define register offset=0x110 size=4 [ DV DA FA FB NAP WM ];

# Decode-time context: how the operand tables talk to the zero-length tables commit and fl_*.
define register offset=0x1000 size=4 contextreg;
define context contextreg
  et   = (0, 2)  noflow    # effective operand type: 0 ubyte 1 sbyte 2 uhalf 3 shalf 4 uword 5 sword
  kd   = (3, 4)  noflow    # destination kind: 1 register, 2 %psw, 3 memory
  dn   = (5, 8)  noflow    # destination register number
  det  = (9, 11) noflow    # destination type
  ota  = (12, 12) noflow   # type of source operand a is signed
  otb  = (13, 13) noflow   # type of source operand b is signed
  spsw = (14, 14) noflow   # a source operand is %psw
;

# Opcode byte
define token opbyte (8)
  op      = (0, 7)
;
# Operand descriptor: mode in the high nibble, register in the low nibble
define token desc (8)
  dm      = (4, 7)
  dr      = (0, 3)
  drn     = (0, 3)
  doff    = (0, 3)
  dlit    = (0, 7)
  dlits   = (0, 7) signed
;
define token bdata (8)
  bd      = (0, 7)
  bds     = (0, 7) signed
;
# Immediates and displacements are LITTLE-endian in the instruction stream (the language is big-endian)
define token hdata (16)
  hd_lo   = (8, 15)
  hd_hi   = (0, 7)
  hd_his  = (0, 7) signed
;
define token wdata (32)
  wd_b0   = (24, 31)
  wd_b1   = (16, 23)
  wd_b2   = (8, 15)
  wd_b3   = (0, 7)
  wd_b3s  = (0, 7) signed
;
define token op2byte (8)
  op2     = (0, 7)
;
define token copdata (32)
  cop_b0  = (24, 31)
  cop_b1  = (16, 23)
  cop_b2  = (8, 15)
  cop_b3  = (0, 7)
;

attach variables [ dr ]
  [ r0 r1 r2 r3 r4 r5 r6 r7 r8 fp ap psw sp pcbp isp pc ];

# PSW as an operand: flags composed from / split into C V Z N
macro pswget(o) {
  local cc:4 = zext(CF);
  local vv:4 = zext(VF);
  local zz:4 = zext(ZF);
  local nn:4 = zext(NF);
  o = psw | (cc << 18) | (vv << 19) | (zz << 20) | (nn << 21);
}
# write with the read-only fields (ET, TM, ISC, R: bits 0-6, 8) preserved
macro pswput(v) {
  psw = (psw & 0x17f) | (v & 0xffc3fe80);
  local f:4 = (v >> 18) & 1;
  CF = f:1;
  f = (v >> 19) & 1;
  VF = f:1;
  f = (v >> 20) & 1;
  ZF = f:1;
  f = (v >> 21) & 1;
  NF = f:1;
}
# write every field (context switches, gates, returns)
macro pswset(v) {
  psw = v & 0xffc3ffff;
  local f:4 = (v >> 18) & 1;
  CF = f:1;
  f = (v >> 19) & 1;
  VF = f:1;
  f = (v >> 20) & 1;
  ZF = f:1;
  f = (v >> 21) & 1;
  NF = f:1;
}

define pcodeop wait_for_interrupt;
define pcodeop cache_flush;
define pcodeop mmu_enable;
define pcodeop mmu_disable;
define pcodeop mmu_translate;
define pcodeop interrupt_acknowledge;
define pcodeop coprocessor_op;
define pcodeop coprocessor_read;
define pcodeop coprocessor_write;
define pcodeop coprocessor_rw;

# Branch displacements (relative to the start of the branch instruction)
d8: tgt is bds [ tgt = inst_start + bds; ]
{
  export *:4 tgt;
}
d16: tgt is hd_lo & hd_hi & hd_his [ tgt = inst_start + (hd_lo | (hd_his << 8)); ]
{
  export *:4 tgt;
}
# direct targets of JMP / JSB / CALL: absolute address, pc-relative displacement
abs32: "$"^val is wd_b0 & wd_b1 & wd_b2 & wd_b3 & wd_b3s [ val = wd_b0 | (wd_b1 << 8) | (wd_b2 << 16) | (wd_b3 << 24); ]
{
  export *:4 val;
}
pcw32: tgt is wd_b0 & wd_b1 & wd_b2 & wd_b3 & wd_b3s [ tgt = inst_start + (wd_b0 | (wd_b1 << 8) | (wd_b2 << 16) | (wd_b3s << 24)); ]
{
  export *:4 tgt;
}
pch16: tgt is hd_lo & hd_hi & hd_his [ tgt = inst_start + (hd_lo | (hd_his << 8)); ]
{
  export *:4 tgt;
}
pcb8: tgt is bds [ tgt = inst_start + bds; ]
{
  export *:4 tgt;
}

'''


def main():
    build_modes()
    out.append(HEADER)
    gen_src_tables()
    gen_src0_table()
    gen_dst_tables()
    gen_ea_tables()
    gen_flag_tables()
    gen_wmask()
    gen_insf_flags()
    gen_misc_flag_tables()
    gen_alu()
    gen_tst_cmp_stack()
    gen_branches()
    gen_system()
    sys.stdout.write('\n'.join(out) + '\n')


if __name__ == '__main__':
    main()
