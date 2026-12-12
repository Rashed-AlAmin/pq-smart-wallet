"""Allow-list vetting check for PQDelegate7702 (blind review 2, M-1).

A verifier codehash may go on the allow-list only if its runtime bytecode contains NONE of:
SLOAD, SSTORE, TLOAD, TSTORE, CALL, STATICCALL, DELEGATECALL, CALLCODE, SELFDESTRUCT. Then its behaviour cannot depend
on mutable state or on other contracts' code, except through EXTCODECOPY (the key pointer, which is immutable SSTORE2
code). The scan is linear (PUSH data and the solc metadata tail are skipped), so it OVER-approximates: a hit anywhere
fails the build. Prints each contract's EXTCODEHASH (keccak256 of runtime) for the allow-list.
Usage: .venv/bin/python -I bench/verifier_purity.py ZKNOX_ethfalcon ZKNOX_falcon ZKNOX_dilithium ZKNOX_ethdilithium
"""
import os
import subprocess
import sys

from Crypto.Hash import keccak

FORGE = os.path.expanduser("~/.foundry/bin/forge")
FORBIDDEN = {0x54: "SLOAD", 0x55: "SSTORE", 0x5C: "TLOAD", 0x5D: "TSTORE", 0xF1: "CALL", 0xFA: "STATICCALL",
             0xF4: "DELEGATECALL", 0xF2: "CALLCODE", 0xFF: "SELFDESTRUCT"}
ok = True
for name in sys.argv[1:]:
    rt = subprocess.run([FORGE, "inspect", name, "deployedBytecode"], capture_output=True, text=True, check=True).stdout.split()[-1]
    full = bytes.fromhex(rt[2:])
    code = full
    meta = int.from_bytes(code[-2:], "big")
    if 0 < meta + 2 <= len(code) and code[-meta - 2] in (0xA1, 0xA2, 0xA3):
        code = code[: -meta - 2]
    hits, i = {}, 0
    while i < len(code):
        op = code[i]
        if op in FORBIDDEN:
            hits[FORBIDDEN[op]] = hits.get(FORBIDDEN[op], 0) + 1
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    h = keccak.new(digest_bits=256, data=full).hexdigest()
    print(f"{name:20} codehash 0x{h}  " + ("PURE" if not hits else f"NOT PURE {hits}"))
    ok &= not hits
sys.exit(0 if ok else 1)
