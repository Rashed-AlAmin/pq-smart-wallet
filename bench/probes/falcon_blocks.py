"""Count SHAKE256 squeeze blocks that ZKNox hashToPointNIST needs for each (salt, digest), and correlate with gas.

Instrument only, no signing. It replays the sampling loop of lib/ETHFALCON/src/ZKNOX_HashToPoint.sol:hashToPointNIST:
  SHAKE256(salt || msg), squeezed in RATE=136-byte blocks; each big-endian 2-byte sample < 5q is accepted;
  stop at 512 accepted samples.
Usage: .venv/bin/python -I bench/probes/falcon_blocks.py bench/report/raw/falcon-512-variance.json
"""
import json
import sys
from collections import defaultdict

from Crypto.Hash import SHAKE256

Q = 12289
KQ = 5 * Q
RATE = 136
N = 512


def blocks_needed(salt, msg):
    xof = SHAKE256.new(salt + msg)
    accepted, used, blocks = 0, 0, 0
    buf = b""
    while accepted < N:
        if used == len(buf):
            buf = xof.read(RATE)
            used = 0
            blocks += 1
        v = (buf[used] << 8) | buf[used + 1]
        used += 2
        if v < KQ:
            accepted += 1
    return blocks


d = json.load(open(sys.argv[1]))
rows = []
for g, salt, dig in zip(d["gas_cold"], d["salt"], d["digest"]):
    rows.append((blocks_needed(bytes.fromhex(salt[2:]), bytes.fromhex(dig[2:])), g))
by = defaultdict(list)
for b, g in rows:
    by[b].append(g)
print("blocks  n   gas_min    gas_max    gas_mean")
for b in sorted(by):
    gs = by[b]
    print(f"{b:>6} {len(gs):>3} {min(gs):>10,} {max(gs):>10,} {sum(gs)//len(gs):>10,}")
ks = sorted(by)
if len(ks) > 1:
    overlap = max(by[ks[0]]) >= min(by[ks[1]])
    step = sum(by[ks[1]]) / len(by[ks[1]]) - sum(by[ks[0]]) / len(by[ks[0]])
    print(f"mean gas step per extra block: {step:,.0f}; groups overlap: {overlap}")
