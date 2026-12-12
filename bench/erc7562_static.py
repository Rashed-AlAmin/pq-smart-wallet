"""Static, OVER-APPROXIMATE scan of runtime bytecode for opcodes ERC-7562 bans during validation (OP-011, OP-012, OP-031).

It parses the bytecode linearly (skipping PUSH data and the solc CBOR metadata tail) and reports every banned opcode
PRESENT in the code. Reachability is not checked, so a hit may sit on a path validation never takes (false positive).
A clean result means no banned opcode exists anywhere in that code. Not a substitute for a real ERC-7562 tracer.
Usage: .venv/bin/python -I bench/erc7562_static.py <ContractName> ...   (runs `forge inspect <name> deployedBytecode`)
"""
import os
import subprocess
import sys

FORGE = os.path.expanduser("~/.foundry/bin/forge")
BANNED = {  # ERC-7562 OP-011 (+ OP-031 CREATE, SELFDESTRUCT); GAS is handled separately (OP-012)
    0x31: "BALANCE", 0x32: "ORIGIN", 0x3A: "GASPRICE", 0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP",
    0x43: "NUMBER", 0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x47: "SELFBALANCE", 0x48: "BASEFEE", 0x49: "BLOBHASH",
    0x4A: "BLOBBASEFEE", 0xF0: "CREATE", 0xF5: "CREATE2", 0xFF: "SELFDESTRUCT",
}
CALLS = {0xF1, 0xF2, 0xF4, 0xFA}  # CALL, CALLCODE, DELEGATECALL, STATICCALL


def scan(code):
    if len(code) >= 2:  # strip solc metadata: last 2 bytes = CBOR length
        meta = int.from_bytes(code[-2:], "big")
        if 0 < meta + 2 <= len(code) and code[-meta - 2] in (0xA1, 0xA2, 0xA3):
            code = code[: -meta - 2]
    ops, i = [], 0
    while i < len(code):
        op = code[i]
        ops.append((i, op))
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    hits = {}
    for k, (pc, op) in enumerate(ops):
        if op in BANNED:
            hits.setdefault(BANNED[op], []).append(pc)
        if op == 0x5A and not (k + 1 < len(ops) and ops[k + 1][1] in CALLS):
            hits.setdefault("GAS not followed by *CALL", []).append(pc)
    return hits


for name in sys.argv[1:]:
    rt = subprocess.run([FORGE, "inspect", name, "deployedBytecode"], capture_output=True, text=True, check=True).stdout.split()[-1]
    hits = scan(bytes.fromhex(rt[2:]))
    print(f"{name:22} {len(rt) // 2 - 1:>6} B  " + ("clean" if not hits else "; ".join(f"{k} x{len(v)} @pc {v[:3]}" for k, v in hits.items())))
