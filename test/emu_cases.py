"""Hand-computed p-code test cases for the WE 32100 module (assembled by emu_tests.py, run by EmuCheck.java).

T(name, asm, init, expect): asm is a short sequence (asl syntax); init and expect are comma separated
'reg=hex' (registers r0-r8 fp ap sp psw pcbp isp; condition codes CF VF ZF NF) or 'm<size>:<addr>=hex'
(big-endian memory).  '@END@' is the address of the instruction after the sequence, '@label@' the address of
a label of the sequence.

Every expectation is worked out by hand from the WE 32100 Microprocessor Information Manual (AT&T, 1985):
the 32-bit operand extension of 3.1.1, the flag definitions of 3.5 (the result is the infinite-precision
result; N and Z of logical instructions come from the output value) and the individual instruction pages.
Tests whose name starts with XFAIL_ carry a deliberately wrong expectation and must be reported as failures.
"""

CASES = []


def T(name, asm, init='', expect=''):
    CASES.append((name, asm, init, expect))


DATA = 0x8000
STK = 0x9000


def F(n=0, z=0, c=0, v=0):
    return f'NF={n},ZF={z},CF={c},VF={v}'


# ------------------------------------------------------------------------------------------------------
# 1. Moves: operand extension, full-register writes, big-endian stores
# ------------------------------------------------------------------------------------------------------
T('movw_reg', 'movw %r1,%r0', 'r1=12345678,r0=ffffffff', 'r0=12345678,' + F())
T('movb_reg_zero_extends', 'movb %r1,%r0', 'r1=aabbcc80,r0=ffffffff', 'r0=00000080,' + F(n=1))
T('movh_reg_sign_extends', 'movh %r1,%r0', 'r1=12348001,r0=0', 'r0=ffff8001,' + F(n=1))
T('movb_store_big_endian', 'movb %r1,(%r2)', 'r1=123456ab,r2=8000,m4:8000=11223344', 'm4:8000=ab223344,' + F(n=1))
T('movh_store_big_endian', 'movh %r1,(%r2)', 'r1=1234abcd,r2=8000,m4:8000=11223344', 'm4:8000=abcd3344,' + F(n=1))
T('movw_load_byte_disp', 'movw 4(%r2),%r0', 'r2=8000,m4:8004=cafebabe', 'r0=cafebabe,' + F(n=1))
T('movw_neg_literal', 'movw &-1,%r0', 'r0=0', 'r0=ffffffff,' + F(n=1))
T('movw_byte_immediate_sign_extends', 'movw &-100,%r0', 'r0=0', 'r0=ffffff9c,' + F(n=1))
T('movb_immediate_unsigned_zero_extends', 'movb &200,%r0', 'r0=ffffffff', 'r0=000000c8,' + F(n=1))
T('movh_byte_immediate_sign_extends', 'movh &-128,%r0', 'r0=0', 'r0=ffffff80,' + F(n=1))
T('movw_sbyte_source', 'movw {sbyte}%r1,%r0', 'r1=000000f0,r0=0', 'r0=fffffff0,' + F(n=1))
T('movb_sbyte_prefix_persists_to_dst', 'movb {sbyte}%r1,%r0', 'r1=000000f0,r0=0', 'r0=fffffff0,' + F(n=1))
T('movw_prefix_persists_store_width', 'movw {ubyte}%r1,(%r2)', 'r1=000000ab,r2=8000,m4:8000=11223344',
  'm4:8000=ab223344,' + F(n=1))
T('movw_prefix_overridden_for_dst', 'movw {ubyte}%r1,{sword}(%r2)', 'r1=000000ab,r2=8000,m4:8000=11223344',
  'm4:8000=000000ab,' + F())
T('movb_uhalf_destination', 'movb %r1,{uhalf}%r0', 'r1=0000ff80,r0=ffffffff', 'r0=00000080,' + F())
T('movw_zero_sets_Z', 'movw &0,%r0', 'r0=55', 'r0=0,' + F(z=1))
T('mcomw', 'mcomw %r1,%r0', 'r1=12345678', 'r0=edcba987,' + F(n=1))
T('mcomb_full_register', 'mcomb %r1,%r0', 'r1=0000000f,r0=0', 'r0=fffffff0,' + F(n=1, v=1))
T('mnegw_one', 'mnegw %r1,%r0', 'r1=1', 'r0=ffffffff,' + F(n=1, c=1))
T('mnegw_zero', 'mnegw %r1,%r0', 'r1=0,r0=5', 'r0=0,' + F(z=1))
T('mnegw_min_overflows', 'mnegw %r1,%r0', 'r1=80000000', 'r0=80000000,' + F(n=1, c=1, v=1))
T('mnegb_manual_example', 'mnegb %r0,%r1', 'r0=01234567', 'r1=ffffff99,' + F(n=1, c=1, v=1))
T('clrw', 'clrw %r0', 'r0=5,NF=1,CF=1,VF=1', 'r0=0,' + F(z=1))
T('clrb_memory', 'clrb (%r2)', 'r2=8000,m4:8000=11223344', 'm4:8000=00223344,' + F(z=1))
T('movaw', 'movaw 8(%r2),%r0', 'r2=8000', 'r0=00008008,' + F())
T('movaw_negative_literal_address_flags', 'movaw -8(%r2),%r0', 'r2=00000004', 'r0=fffffffc,' + F(n=1))

# addressing modes (all load the same marker word)
T('mode_absolute', 'movw $0x8010,%r0', 'm4:8010=11111111', 'r0=11111111')
T('mode_absolute_deferred', 'movw *$0x8010,%r0', 'm4:8010=00008020,m4:8020=22222222', 'r0=22222222')
T('mode_fp_short_offset', 'movw 4(%fp),%r0', 'fp=8000,m4:8004=33333333', 'r0=33333333')
T('mode_ap_short_offset', 'movw 8(%ap),%r0', 'ap=8000,m4:8008=44444444', 'r0=44444444')
T('mode_register_deferred', 'movw (%r3),%r0', 'r3=8040,m4:8040=55555555', 'r0=55555555')
T('mode_byte_disp_negative', 'movw -4(%r3),%r0', 'r3=8044,m4:8040=66666666', 'r0=66666666')
T('mode_halfword_disp', 'movw 0x100(%r3),%r0', 'r3=8000,m4:8100=77777777', 'r0=77777777')
T('mode_halfword_disp_negative', 'movw -0x100(%r3),%r0', 'r3=8200,m4:8100=77777778', 'r0=77777778')
T('mode_word_disp', 'movw 0x12345(%r3),%r0', 'r3=ffff0000,m4:00002345=88888888', 'r0=88888888')
T('mode_byte_disp_deferred', 'movw *4(%r3),%r0', 'r3=8000,m4:8004=00008080,m4:8080=99999999', 'r0=99999999')
T('mode_halfword_disp_deferred', 'movw *0x100(%r3),%r0', 'r3=8000,m4:8100=00008080,m4:8080=9999999a', 'r0=9999999a')
T('mode_word_disp_deferred', 'movw *0x12345(%r3),%r0', 'r3=ffff0000,m4:00002345=00008080,m4:8080=9999999b', 'r0=9999999b')
T('mode_pc_relative', 'movw 6(%pc),%r0\nbrb over1\n@raw 12 34 56 78\nover1:', '', 'r0=12345678')
T('mode_sp_register_base', 'movw 4(%sp),%r0', 'sp=8000,m4:8004=0badf00d', 'r0=0badf00d')
T('write_modes_ap_fp', 'movw %r1,8(%ap)', 'ap=8000,r1=5a5a5a5a', 'm4:8008=5a5a5a5a')

# ------------------------------------------------------------------------------------------------------
# 2. Arithmetic and flags (infinite-precision result, 3.5)
# ------------------------------------------------------------------------------------------------------
T('addw2_signed_overflow', 'addw2 &1,%r1', 'r1=7fffffff', 'r1=80000000,' + F(v=1))
T('addw2_carry_to_zero', 'addw2 &1,%r1', 'r1=ffffffff', 'r1=0,' + F(z=1, c=1))
T('addw2_both_min', 'addw2 %r0,%r1', 'r0=80000000,r1=80000000', 'r1=0,' + F(n=1, c=1, v=1))
T('addw2_plain', 'addw2 %r0,%r1', 'r0=00000005,r1=00000007', 'r1=0000000c,' + F())
T('addw2_negative', 'addw2 %r0,%r1', 'r0=fffffff0,r1=00000010', 'r1=0,' + F(z=1, c=1))
T('addb2_overflow_register_keeps_9_bits', 'addb2 &1,%r1', 'r1=000000ff', 'r1=00000100,' + F(c=1, v=1))
T('addb2_memory_truncates', 'addb2 &1,(%r2)', 'r2=8000,m4:8000=ff112233', 'm4:8000=00112233,' + F(c=1, v=1))
T('addb2_upper_register_bits_ignored', 'addb2 &1,%r1', 'r1=12345609', 'r1=0000000a,' + F())
T('addh2_signed_overflow', 'addh2 &1,%r1', 'r1=00007fff', 'r1=00008000,' + F(v=1))
T('addh2_negative_result', 'addh2 %r0,%r1', 'r0=0000fff0,r1=00000008', 'r1=fffffff8,' + F(n=1))
T('addw3', 'addw3 %r1,%r2,%r0', 'r1=11111111,r2=22222222,r0=0', 'r0=33333333,' + F())
T('addh3_to_memory', 'addh3 %r1,%r2,(%r3)', 'r1=00001000,r2=00000234,r3=8000,m4:8000=ffffffff', 'm4:8000=1234ffff,' + F())
T('subw2_borrow', 'subw2 %r1,%r0', 'r0=5,r1=7', 'r0=fffffffe,' + F(n=1, c=1))
T('subw2_equal', 'subw2 %r1,%r0', 'r0=7,r1=7', 'r0=0,' + F(z=1))
T('subw2_signed_overflow', 'subw2 %r1,%r0', 'r0=80000000,r1=1', 'r0=7fffffff,' + F(n=1, v=1))
T('subw3_order', 'subw3 %r1,%r2,%r0', 'r1=3,r2=10', 'r0=d,' + F())
T('subb2_underflow', 'subb2 &1,%r0', 'r0=0', 'r0=ffffffff,' + F(n=1, c=1, v=1))
T('subh3', 'subh3 &1,%r1,%r0', 'r1=00008000', 'r0=ffff7fff,' + F(n=1, c=0, v=1))
T('incw_wraps', 'incw %r0', 'r0=ffffffff', 'r0=0,' + F(z=1, c=1))
T('incw_overflow', 'incw %r0', 'r0=7fffffff', 'r0=80000000,' + F(v=1))
T('decw_borrow', 'decw %r0', 'r0=0', 'r0=ffffffff,' + F(n=1, c=1))
T('decb_register', 'decb %r0', 'r0=0', 'r0=ffffffff,' + F(n=1, c=1, v=1))
T('inch_memory', 'inch (%r2)', 'r2=8000,m4:8000=7fff1234', 'm4:8000=80001234,' + F(v=1))
T('mulw2', 'mulw2 %r1,%r0', 'r0=3,r1=4', 'r0=c,' + F())
T('mulw2_overflow', 'mulw2 %r1,%r0', 'r0=00010000,r1=00010000', 'r0=0,' + F(v=1))
T('mulw2_negative', 'mulw2 %r1,%r0', 'r0=fffffffd,r1=00000002', 'r0=fffffffa,' + F(n=1))
T('mulb3_overflow_register_keeps_result', 'mulb3 %r1,%r2,%r0', 'r1=14,r2=14', 'r0=00000190,' + F(v=1))
T('mulh2_signed', 'mulh2 %r1,%r0', 'r0=0000ffff,r1=00000003', 'r0=fffffffd,' + F(n=1))
T('divw2_truncates_toward_zero', 'divw2 %r1,%r0', 'r0=fffffff9,r1=2', 'r0=fffffffd,' + F(n=1))
T('divw3_order', 'divw3 %r1,%r2,%r0', 'r1=7,r2=64,r0=0', 'r0=e,' + F())
T('divw2_min_by_minus_one', 'divw2 %r1,%r0', 'r0=80000000,r1=ffffffff', 'r0=80000000,' + F(v=1))
T('divb2_unsigned_bytes', 'divb2 %r1,%r0', 'r0=c8,r1=3', 'r0=42,' + F())
T('divh2_signed', 'divh2 %r1,%r0', 'r0=0000fff6,r1=00000002', 'r0=fffffffb,' + F(n=1))
T('modw2_sign_of_dividend', 'modw2 %r1,%r0', 'r0=fffffff9,r1=2', 'r0=ffffffff,' + F(n=1))
T('modw3', 'modw3 %r1,%r2,%r0', 'r1=7,r2=64,r0=0', 'r0=2,' + F())
T('modb2', 'modb2 &7,%r0', 'r0=64', 'r0=2,' + F())
T('divw2_uword_unsigned_when_both_unsigned', 'divw2 {uword}%r1,{uword}%r0', 'r0=fffffffe,r1=2', 'r0=7fffffff,' + F())
T('divw2_mixed_signedness_is_unsigned', 'divw2 {uword}%r1,{sword}%r0', 'r0=fffffffe,r1=2', 'r0=7fffffff,' + F())

# ------------------------------------------------------------------------------------------------------
# 3. Logic, tests and compares
# ------------------------------------------------------------------------------------------------------
T('andw2', 'andw2 %r1,%r0', 'r0=f0f0f0f0,r1=ff00ff00', 'r0=f000f000,' + F(n=1))
T('orw2', 'orw2 %r1,%r0', 'r0=f0f0f0f0,r1=0f0f0f0f', 'r0=ffffffff,' + F(n=1))
T('xorw3', 'xorw3 %r1,%r2,%r0', 'r1=ffff0000,r2=ff00ff00', 'r0=00ffff00,' + F())
T('orb2_clears_upper_register_bits', 'orb2 &15,%r0', 'r0=12345670', 'r0=0000007f,' + F())
T('andb2_zero', 'andb2 &15,%r0', 'r0=12345670', 'r0=0,' + F(z=1))
T('andh3_memory', 'andh3 &255,%r1,(%r2)', 'r1=1234abcd,r2=8000,m4:8000=ffffffff', 'm4:8000=00cdffff,' + F())
T('xorw2_zero_result', 'xorw2 %r0,%r0', 'r0=deadbeef', 'r0=0,' + F(z=1))
T('bitw_zero', 'bitw &16,%r0', 'r0=20', F(z=1))
T('bitw_negative', 'bitw %r1,%r0', 'r0=80000001,r1=ffffffff', F(n=1))
T('tstw_negative', 'tstw %r0', 'r0=80000000', F(n=1))
T('tstw_zero', 'tstw %r0', 'r0=0', F(z=1))
T('tstb_unsigned_byte_never_negative', 'tstb %r0', 'r0=00000080', F())
T('tsth_signed_negative', 'tsth %r0', 'r0=00008000', F(n=1))
T('cmpw_less', 'cmpw %r1,%r0', 'r0=5,r1=10', F(n=1, c=1))
T('cmpw_signed_vs_unsigned', 'cmpw %r1,%r0', 'r0=ffffffff,r1=1', F(n=1, c=0))
T('cmpw_equal', 'cmpw %r1,%r0', 'r0=7,r1=7', F(z=1))
T('cmpw_greater', 'cmpw %r1,%r0', 'r0=10,r1=5', F())
T('cmpb_unsigned_bytes', 'cmpb %r1,%r0', 'r0=00000080,r1=00000001', F())
T('cmph_signed_halfwords', 'cmph %r1,%r0', 'r0=00008000,r1=00000001', F(n=1, c=0))
T('cmpw_leaves_operands', 'cmpw %r1,%r0', 'r0=5,r1=10', 'r0=5,r1=10')

# ------------------------------------------------------------------------------------------------------
# 4. Shifts, rotate, bit fields
# ------------------------------------------------------------------------------------------------------
T('llsw3', 'llsw3 &4,%r1,%r0', 'r1=0f000001', 'r0=f0000010,' + F(n=1))
T('lrsw3', 'lrsw3 &4,%r1,%r0', 'r1=f0000010', 'r0=0f000001,' + F())
T('arsw3', 'arsw3 &4,%r1,%r0', 'r1=f0000010', 'r0=ff000001,' + F(n=1))
T('alsw3_manual_example', 'alsw3 &2,%r0,%r0', 'r0=0f0fdffd', 'r0=3c3f7ff4,' + F())
T('alsw3_sign_bit_kept', 'alsw3 &1,%r1,%r0', 'r1=80000001', 'r0=80000002,' + F(n=1))
T('alsw3_no_bits_pass_the_sign', 'alsw3 &1,%r1,%r0', 'r1=40000000', 'r0=0,' + F(z=1))
T('llsh3_manual_example', 'llsh3 &2,%r0,%r0', 'r0=0f0fdffd', 'r0=ffff7ff4,' + F(v=1))
T('arsh3_manual_example', 'arsh3 &2,%r0,%r0', 'r0=0f0f77af', 'r0=00001deb,' + F())
T('arsb3_sign_from_byte', 'arsb3 &1,%r1,%r0', 'r1=000000f0', 'r0=000000f8,' + F(n=1))
T('rotw_manual_example', 'rotw &0x404,%r0,%r0', 'r0=0f00007e', 'r0=e0f00007,' + F(n=1))
T('rotw_zero_count', 'rotw &0,%r1,%r0', 'r1=12345678', 'r0=12345678,' + F())
T('shift_count_low_five_bits', 'llsw3 &33,%r1,%r0', 'r1=1', 'r0=2,' + F())
T('insfw_manual_example', 'insfw &11,&8,%r1,%r0', 'r0=abcdef01,r1=00000567', 'r0=abc56701,' + F(n=1))
T('extfw_manual_example', 'extfw &10,&4,(%r2),%r0', 'r2=8000,m4:8000=01234567,r0=ffffffff', 'r0=00000456,' + F())
T('insfw_wraps_around', 'insfw &7,&28,%r1,%r0', 'r0=0,r1=000000ab', 'r0=b000000a,' + F(n=1))
T('extfw_wraps_around', 'extfw &7,&28,%r1,%r0', 'r1=1234567f', 'r0=000000f1,' + F())
T('insfb_inside_byte', 'insfb &3,&2,%r1,%r0', 'r0=000000ff,r1=00000005', 'r0=000000d7,' + F(n=1))
T('insfb_beyond_byte_sets_V_keeps_upper_bits', 'insfb &7,&4,%r1,%r0', 'r0=000000ff,r1=000000ff', 'r0=000000ff,' + F(n=1, v=1))
T('extfb_field', 'extfb &7,&4,%r1,%r0', 'r1=000000ab,r0=ffffffff', 'r0=0000000a,' + F())
T('extfw_full_width', 'extfw &31,&0,%r1,%r0', 'r1=89abcdef', 'r0=89abcdef,' + F(n=1))
T('extfh_field_too_large_for_dst', 'extfh &19,&0,{uword}%r1,{shalf}%r0', 'r1=000abcde,r0=0', 'r0=000abcde,' + F(n=1, v=1))

# ------------------------------------------------------------------------------------------------------
# 5. Branches, returns and jumps: every condition against several flag settings
# ------------------------------------------------------------------------------------------------------
COND = {  # name: (branch, return, predicate(N, Z, C, V))
    'ge': ('bge', 'rgeq', lambda n, z, c, v: (n == 0) or (z == 1)),
    'g': ('bg', 'rgtr', lambda n, z, c, v: (n == 0) and (z == 0)),
    'l': ('bl', 'rlss', lambda n, z, c, v: (n == 1) and (z == 0)),
    'le': ('ble', 'rleq', lambda n, z, c, v: (n == 1) or (z == 1)),
    'geu': ('bgeu', 'rgequ', lambda n, z, c, v: c == 0),
    'gu': ('bgu', 'rgtru', lambda n, z, c, v: (c == 0) and (z == 0)),
    'lu': ('blu', 'rlssu', lambda n, z, c, v: c == 1),
    'leu': ('bleu', 'rlequ', lambda n, z, c, v: (c == 1) or (z == 1)),
    'vc': ('bvc', 'rvc', lambda n, z, c, v: v == 0),
    'vs': ('bvs', 'rvs', lambda n, z, c, v: v == 1),
    'ne': ('bne', 'rneq', lambda n, z, c, v: z == 0),
    'e': ('be', 'reql', lambda n, z, c, v: z == 1),
    'neu': ('bneu', 'rnequ', lambda n, z, c, v: z == 0),
    'eu': ('beu', 'reqlu', lambda n, z, c, v: z == 1),
}
FLAGSETS = [(0, 0, 0, 0), (1, 1, 1, 1), (1, 0, 1, 0), (0, 1, 0, 1), (1, 0, 0, 1), (0, 0, 1, 1)]


def cond_tests():
    for cn, (br, rt, pred) in COND.items():
        for k, (n, z, c, v) in enumerate(FLAGSETS):
            fl = f'NF={n},ZF={z},CF={c},VF={v}'
            taken = bool(pred(n, z, c, v))
            lab = f'c{len(CASES)}'
            T(f'{br}b_{k}', f'{br}b {lab}t\nmovw &1,%r2\nbrb {lab}d\n{lab}t:\nmovw &2,%r2\n{lab}d:', 'r2=0,' + fl,
              f'r2={2 if taken else 1}')
            if k in (0, 3):
                lab = f'c{len(CASES)}'
                T(f'{br}h_{k}', f'{br}h {lab}t\nmovw &1,%r2\nbrb {lab}d\n{lab}t:\nmovw &2,%r2\n{lab}d:', 'r2=0,' + fl,
                  f'r2={2 if taken else 1}')
            if k in (0, 1, 2, 3):
                lab = f'c{len(CASES)}'
                T(f'{rt}_{k}', f'{rt}\nmovw &1,%r2\nbrb {lab}d\n{lab}t:\nmovw &2,%r2\n{lab}d:',
                  f'r2=0,sp={STK + 4:x},m4:{STK:x}=@{lab}t@,' + fl,
                  f'r2={2 if taken else 1},sp={(STK if taken else STK + 4):x}')


cond_tests()
T('brb_forward', 'brb f1\nmovw &1,%r0\nf1:\nmovw &2,%r1', 'r0=0,r1=0', 'r0=0,r1=2')
T('brh_backward', 'brb g2\ng1:\nbrb g3\ng2:\nbrh g1\ng3:\nmovw &9,%r0', 'r0=0', 'r0=9')
T('jmp_absolute_target', 'jmp $j1\nmovw &1,%r0\nj1:\nmovw &2,%r1', 'r0=0,r1=0', 'r0=0,r1=2')
T('jmp_register_deferred', 'jmp (%r3)\nmovw &1,%r0\nj2:\nmovw &2,%r1', 'r3=@j2@,r0=0,r1=0', 'r0=0,r1=2')
T('jmp_pc_relative_direct', 'jmp j3\nmovw &1,%r0\nj3:\nmovw &2,%r1', 'r0=0,r1=0', 'r0=0,r1=2')
T('bsbb_rsb', f'bsbb s1\nrtn:\nbrb s2\ns1:\nmovw &7,%r0\nrsb\ns2:\nmovw &8,%r1', f'sp={STK:x},r0=0,r1=0',
  f'r0=7,r1=8,sp={STK:x},m4:{STK:x}=@rtn@')
T('jsb_rsb', f'jsb $s3\nbrb s4\ns3:\nmovw &7,%r0\nrsb\ns4:\nmovw &8,%r1', f'sp={STK:x},r0=0,r1=0',
  f'r0=7,r1=8,sp={STK:x}')
T('bsbh_pushes_return', f'bsbh s5\ns6:\nbrb s7\ns5:\nrsb\ns7:\nnop', f'sp={STK:x}', f'sp={STK:x},m4:{STK:x}=@s6@')

# ------------------------------------------------------------------------------------------------------
# 6. Stack, calls, SAVE / RESTORE
# ------------------------------------------------------------------------------------------------------
T('pushw_popw', 'pushw %r0\npopw %r1', f'sp={STK:x},r0=cafebabe,r1=0', f'sp={STK:x},r1=cafebabe,m4:{STK:x}=cafebabe')
T('pushw_flags', 'pushw %r0', f'sp={STK:x},r0=80000000', f'sp={STK + 4:x},' + F(n=1))
T('pushaw', 'pusha 8(%r2)', f'sp={STK:x},r2=8000', f'sp={STK + 4:x},m4:{STK:x}=00008008')
T('popw_to_memory', 'popw (%r2)', f'sp={STK + 4:x},r2=8000,m4:{STK:x}=11223344', f'sp={STK:x},m4:8000=11223344')
T('save_r3', 'save %r3', f'sp={STK:x},fp=1234,r3=a3,r4=a4,r5=a5,r6=a6,r7=a7,r8=a8',
  f'sp={STK + 28:x},fp={STK + 28:x},m4:{STK:x}=00001234,m4:{STK + 4:x}=a3,m4:{STK + 8:x}=a4,m4:{STK + 12:x}=a5,'
  f'm4:{STK + 16:x}=a6,m4:{STK + 20:x}=a7,m4:{STK + 24:x}=a8')
T('save_r6', 'save %r6', f'sp={STK:x},fp=1234,r6=a6,r7=a7,r8=a8',
  f'sp={STK + 28:x},fp={STK + 28:x},m4:{STK:x}=00001234,m4:{STK + 4:x}=a6,m4:{STK + 8:x}=a7,m4:{STK + 12:x}=a8')
T('save_fp_only', 'save %fp', f'sp={STK:x},fp=1234', f'sp={STK + 28:x},fp={STK + 28:x},m4:{STK:x}=00001234')
T('restore_r3', 'restore %r3',
  f'fp={STK + 28:x},sp={STK + 99:x},m4:{STK:x}=00001234,m4:{STK + 4:x}=b3,m4:{STK + 8:x}=b4,m4:{STK + 12:x}=b5,'
  f'm4:{STK + 16:x}=b6,m4:{STK + 20:x}=b7,m4:{STK + 24:x}=b8',
  f'sp={STK:x},fp=1234,r3=b3,r4=b4,r5=b5,r6=b6,r7=b7,r8=b8')
T('call_ret_with_frame',
  'pushw &10\npushw &20\ncall -8(%sp),$f1\nbrb done1\nf1:\nsave %r6\nmovw 0(%ap),%r0\naddw2 4(%ap),%r0\nrestore %r6\n@raw 08\ndone1:\nmovw &5,%r4',
  f'sp={STK:x},ap=5555,fp=6666,r6=a6,r7=a7,r8=a8,r4=0',
  f'r0=1e,sp={STK:x},ap=5555,fp=6666,r6=a6,r7=a7,r8=a8,r4=5,m4:{STK:x}=0000000a,m4:{STK + 4:x}=00000014,'
  f'm4:{STK + 12:x}=00005555')
T('call_sets_ap_and_pushes_pc_and_ap',
  'call 8(%r2),$f2\nbrb done2\nf2:\nnop\ndone2:', f'sp={STK:x},r2=7000,ap=1234',
  f'ap=00007008,sp={STK + 8:x},m4:{STK + 4:x}=00001234')
T('ret_restores_sp_from_ap', '@raw 08', f'sp={STK + 0x20:x},ap={STK:x},m4:{STK + 0x1c:x}=00001234,m4:{STK + 0x18:x}=@END@',
  f'sp={STK:x},ap=00001234')

# ------------------------------------------------------------------------------------------------------
# 7. PSW as an operand
# ------------------------------------------------------------------------------------------------------
T('psw_reads_condition_flags', 'movw %psw,%r0', 'NF=1,ZF=0,CF=1,VF=0,r0=0', 'r0=00240000')
T('psw_all_flags', 'movw %psw,%r0', 'NF=1,ZF=1,CF=1,VF=1,r0=0', 'r0=003c0000')
T('psw_source_leaves_flags', 'movw %psw,%r0', 'NF=0,ZF=1,CF=0,VF=0', 'r0=00100000,' + F(z=1))
T('psw_destination_loads_flags', 'movw %r1,%psw', 'r1=00280000,NF=0,ZF=1,CF=1,VF=0', 'NF=1,ZF=0,CF=0,VF=1,psw=0')
T('psw_destination_keeps_read_only_bits', 'movw %r1,%psw', 'r1=0000017f,psw=00000100', 'psw=00000100')
T('psw_destination_writes_ipl', 'movw %r1,%psw', 'r1=0000e000', 'psw=0000e000')
T('addw2_to_psw_takes_flags_from_result', 'addw2 &1,%psw', 'psw=0', 'psw=0,' + F())
T('orw2_psw_immediate', 'orw2 &0x00040000,%psw', 'psw=0', 'CF=1,NF=0,ZF=0,VF=0')
T('tstw_psw_source_unaffected', 'tstw %psw', 'NF=0,ZF=0,CF=1,VF=1', F(c=1, v=1))
T('cmpw_psw_source_unaffected', 'cmpw %psw,%r0', 'NF=0,ZF=1,CF=0,VF=0,r0=1', F(z=1))

# ------------------------------------------------------------------------------------------------------
# 8. Block and string instructions, swap
# ------------------------------------------------------------------------------------------------------
T('movblw', 'movblw', 'r0=8000,r1=8100,r2=3,m4:8000=11111111,m4:8004=22222222,m4:8008=33333333',
  'r0=0000800c,r1=0000810c,r2=0,m4:8100=11111111,m4:8104=22222222,m4:8108=33333333')
T('movblw_zero_count', 'movblw', 'r0=8000,r1=8100,r2=0,m4:8100=deadbeef', 'r0=8000,r1=8100,r2=0,m4:8100=deadbeef')
T('strend', 'strend', 'r0=8000,m4:8000=61626300,m4:8004=64000000', 'r0=00008003')
T('strend_empty', 'strend', 'r0=8000,m4:8000=00000000', 'r0=00008000')
T('strcpy', 'strcpy', 'r0=8000,r1=8100,m4:8000=61626300,m4:8100=ffffffff,m4:8104=ffffffff',
  'r0=00008003,r1=00008103,m4:8100=61626300,m4:8104=ffffffff')
T('swapwi', 'swapwi (%r2)', 'r0=9,r2=8000,m4:8000=5', 'r0=5,m4:8000=9,' + F())
T('swapwi_flags_from_new_r0', 'swapwi (%r2)', 'r0=1,r2=8000,m4:8000=80000000', 'r0=80000000,m4:8000=1,' + F(n=1))
T('swapbi', 'swapbi (%r2)', 'r0=aabbccdd,r2=8000,m4:8000=11223344', 'r0=11,m4:8000=dd223344,' + F())
T('swaphi', 'swaphi (%r2)', 'r0=aabbccdd,r2=8000,m4:8000=80003344', 'r0=ffff8000,m4:8000=ccdd3344,' + F(n=1))
T('mverno', 'mverno', 'r0=0', 'r0=0000001a')
T('nop2_skips_a_byte', 'nop2 0x55\nmovw &1,%r0', 'r0=0', 'r0=1')
T('nop3_skips_two_bytes', 'nop3 0x55,0x55\nmovw &1,%r0', 'r0=0', 'r0=1')

# ------------------------------------------------------------------------------------------------------
# 9. Traps, gates, process switches (memory laid out as in the manual, chapter 4)
# ------------------------------------------------------------------------------------------------------
GATEMEM = 'm4:0=00007000,'     # first-level gate table at 0 points to the second-level table at 0x7000
T('divw2_by_zero_enters_handler',
  'divw2 &0,%r0',
  GATEMEM + f'm4:7000=000001c0,m4:7004=@END@,sp={STK:x},psw=00000140,r0=5',
  f'sp={STK + 8:x},m4:{STK:x}=@START@,m4:{STK + 4:x}=00000103,psw=000001bf,r0=5')
T('bpt_enters_handler_with_isc_14',
  'bpt',
  GATEMEM + f'm4:7070=000001c0,m4:7074=@END@,sp={STK:x},psw=00000000',
  f'sp={STK + 8:x},m4:{STK:x}=@END@,m4:{STK + 4:x}=00000073,psw=000000bf')
T('extop_reserved_opcode',
  'extop 0x2f',
  GATEMEM + f'm4:7018=000001c0,m4:701c=@END@,sp={STK:x},psw=0',
  f'sp={STK + 8:x},m4:{STK:x}=@START@,m4:{STK + 4:x}=0000001b')
T('gate_and_retg',
  'gate\nbrb gd\ngh:\nmovw &7,%r5\nretg\ngd:\nmovw &8,%r6',
  GATEMEM + f'm4:7008=00000800,m4:700c=@gh@,r0=0,r1=8,sp={STK:x},psw=00003400,r5=0,r6=0',
  f'r5=7,r6=8,sp={STK:x}')
T('gate_pushes_return_and_psw',
  'gate\ngret:\nnop',
  GATEMEM + f'm4:7008=00000000,m4:700c=@END@,r0=0,r1=8,sp={STK:x},psw=00001800',
  f'sp={STK + 8:x},m4:{STK:x}=@gret@,m4:{STK + 4:x}=0000180a')
T('mmu_enable_traps', 'enbvjmp', 'r0=@END@', 'TRAP=mmu_enable')
T('wait_traps', 'wait', '', 'TRAP=wait_for_interrupt')
T('cflush_traps', 'cflush', '', 'TRAP=cache_flush')
T('intack_traps', 'intack', '', 'TRAP=interrupt_acknowledge')
T('movtrw_traps', 'movtrw (%r2),%r0', 'r2=8000', 'TRAP=mmu_translate')
T('spop_traps', 'spop 0x12345678', '', 'TRAP=coprocessor_op')
T('spoprd_traps', 'spoprd 0x12345678,(%r2)', 'r2=8000', 'TRAP=coprocessor_read')
T('spopwd_traps', 'spopwd 0x12345678,(%r2)', 'r2=8000', 'TRAP=coprocessor_write')
T('spopd2_traps', 'spopd2 0x12345678,(%r2),4(%r2)', 'r2=8000', 'TRAP=coprocessor_rw')


# destination types given by a prefix, unsigned words
T('addh2_uword_destination', 'addh2 &1,{uword}%r1', 'r1=ffffffff', 'r1=0,' + F(c=1, v=1))
T('subw2_unsigned_borrow', 'subw2 {uword}%r1,{uword}%r0', 'r0=1,r1=2', 'r0=ffffffff,' + F(n=1, c=1, v=1))
T('addw2_sbyte_destination_flags', 'addw2 &100,{sbyte}%r1', 'r1=0000007f', 'r1=000000e3,' + F(v=1))
T('movh_memory_destination_uses_type_prefix', 'movh %r1,{ubyte}(%r2)', 'r1=00001234,r2=8000,m4:8000=ffffffff', 'm4:8000=34ffffff,' + F(v=1))

# process switches (PCB layout of chapter 4)
T('callps_saves_context_and_switches',
  'callps\ncps:\nnop',
  f'r0=7800,pcbp=7400,isp=7c00,sp={STK:x},psw=0001e000,m4:7800=00000000,m4:7804=@END@,m4:7808=0000a000',
  f'isp=7c04,m4:7c00=00007400,m4:7404=@cps@,m4:7400=0001e001,m4:7408={STK:x},pcbp=00007800,psw=0000003b,sp=0000a000')
T('callps_with_register_save',
  'callps',
  f'r0=7800,pcbp=7400,isp=7c00,sp={STK:x},fp=1111,ap=2222,r1=3333,r8=8888,psw=0,m4:7800=00000100,m4:7804=@END@,m4:7808=0000a000,m4:7840=0',
  f'm4:7414=00002222,m4:7418=00001111,m4:741c=00007800,m4:7420=3333,m4:743c=8888,fp=00007434,r0=00007848,r2=0,pcbp=00007800,'
  f'psw=0000013b,sp=0000a000')
T('retps_restores_context',
  'retps',
  f'isp=7c04,m4:7c00=00007400,m4:7400=0001e000,m4:7404=@END@,m4:7408={STK:x},psw=0,sp=0',
  f'isp=7c00,pcbp=00007400,psw=0001e03b,sp={STK:x}')

# deliberately wrong expectations: the check must fail on them
T('XFAIL_movw_wrong_value', 'movw %r1,%r0', 'r1=12345678', 'r0=12345679')
T('XFAIL_addw2_wrong_flag', 'addw2 &1,%r1', 'r1=ffffffff', 'r1=0,CF=0')
