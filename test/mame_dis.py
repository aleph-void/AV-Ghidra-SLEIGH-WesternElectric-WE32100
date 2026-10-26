#!/usr/bin/env python3
"""Disassemble every 32-byte slot of a corpus with MAME's unidasm (-arch we32100), one slot at a time.

  mame_dis.py <corpus.bin> <out.txt> [slot-size]

Output: one line per slot, "<index> <length> <text>" (length = number of raw bytes MAME printed).
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

UNIDASM = os.environ.get('UNIDASM', shutil.which('unidasm') or 'unidasm')
CH = 1000


def work(args):
    path, first, count, slot = args
    res = []
    for k in range(count):
        i = first + k
        line = ''
        for _attempt in range(5):      # unidasm always prints a line; retry when the process was killed / failed
            r = subprocess.run([UNIDASM, path, '-arch', 'we32100', '-basepc', format(i * slot, 'x'), '-skip', str(k * slot),
                                '-count', '1'], capture_output=True, text=True)
            line = r.stdout.strip().split('\n')[0] if r.stdout.strip() else ''
            if line:
                break
        else:
            raise SystemExit(f'unidasm produced no output for slot {i}')
        # "<addr>: <bytes>  <text>"
        addr, _, rest = line.partition(': ')
        raw, _, text = rest.partition('  ')
        n = len(raw.split())
        res.append(f'{i} {n} {text.strip()}')
    return res


def main():
    corpus, outf = sys.argv[1], sys.argv[2]
    slot = int(sys.argv[3]) if len(sys.argv) > 3 else 32
    data = open(corpus, 'rb').read()
    n = len(data) // slot
    tmp = tempfile.mkdtemp(prefix='mame-dis.', dir=os.environ.get('TMPDIR', '/tmp'))
    jobs = []
    for c in range(0, n, CH):
        cnt = min(CH, n - c)
        p = os.path.join(tmp, f'c{c}.bin')
        open(p, 'wb').write(data[c * slot:(c + cnt) * slot])
        jobs.append((p, c, cnt, slot))
    with ThreadPoolExecutor(max_workers=int(os.environ.get('JOBS', '18'))) as ex, open(outf, 'w') as o:
        for res in ex.map(work, jobs):
            o.write('\n'.join(res) + '\n')
    shutil.rmtree(tmp)


if __name__ == '__main__':
    main()
