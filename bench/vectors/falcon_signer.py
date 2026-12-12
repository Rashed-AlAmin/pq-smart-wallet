"""PQ-Bench Falcon test-vector signer: a thin wrapper around the PINNED upstream ZKNox reference code.

It contains no cryptography of its own. Key generation, signing and encoding all come from
lib/ETHFALCON/pythonref at the submodule commit. This file only:
  - seeds key generation from a public, fixed seed (these are TEST keys, not secrets),
  - signs deterministically (upstream's signing_randombytes(deterministic=True)),
  - converts the output to the on-chain ABI formats ZKNOX_ethfalcon / ZKNOX_falcon expect.

Called by forge through vm.ffi in the `bench` profile only:
  .venv/bin/python -I bench/vectors/falcon_signer.py pk   <version> <i>
  .venv/bin/python -I bench/vectors/falcon_signer.py sign <version> <i> <0x-digest32>
version: "ethfalcon" (Keccak-CTR hash-to-point) or "falcon" (NIST, SHAKE256).
Output: one 0x-hex line on stdout.
  pk   -> abi.encode(uint256[32] ntth compacted)   (the input to setKey)
  sign -> salt (40 bytes) || s2 compacted (32 x 32-byte words)   (the ERC-7913 signature)
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.join(ROOT, "lib", "ETHFALCON", "pythonref")
CACHE = os.path.join(ROOT, "bench", "vectors", ".cache")
sys.path.insert(0, REF)  # -I mode leaves the script dir off sys.path, so the pinned upstream code is added explicitly

from Crypto.Hash import SHAKE256  # noqa: E402
from common import falcon_compact, q  # noqa: E402
from encoding import decompress  # noqa: E402
from falcon import HEAD_LEN, SALT_LEN, Params, SecretKey  # noqa: E402
from keccak_prng import KeccakPRNG  # noqa: E402
from polyntt.poly import Poly  # noqa: E402
from shake import SHAKE  # noqa: E402

N = 512
XOF = {"ethfalcon": KeccakPRNG, "falcon": SHAKE}


def _seeded(label):
    h = SHAKE256.new(label.encode())
    return h.read


def secret_key(version, i):
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, "{}-key-{}.json".format(version, i))
    if os.path.exists(path):
        with open(path) as f:
            polys = json.load(f)
        return SecretKey(N, polys=polys)
    sk = SecretKey(N, randombytes=_seeded("PQ-BENCH/v1/{}/key-{}".format(version, i)))
    with open(path, "w") as f:
        json.dump([sk.f, sk.g, sk.F, sk.G], f)
    return sk


def _words(ws):
    return b"".join(w.to_bytes(32, "big") for w in ws)


def pk_abi(version, i):
    sk = secret_key(version, i)
    ntth = falcon_compact(Poly(sk.public_key().pk, q).ntt())
    assert len(ntth) == 32
    # abi.encode(uint256[]): offset, length, elements
    return (32).to_bytes(32, "big") + len(ntth).to_bytes(32, "big") + _words(ntth)


def sign(version, i, digest):
    assert len(digest) == 32
    sk = secret_key(version, i)
    xof = XOF[version]
    rb = sk.signing_randombytes(digest, context=b"PQ-BENCH/v1/" + version.encode(), deterministic=True)
    sig = sk.sign(digest, randombytes=rb, xof=xof)  # upstream self-verifies before returning
    assert sk.public_key().verify(digest, sig, xof=xof)
    salt = sig[HEAD_LEN:HEAD_LEN + SALT_LEN]
    s2 = decompress(sig[HEAD_LEN + SALT_LEN:], Params[N]["sig_bytelen"] - HEAD_LEN - SALT_LEN, N)
    if s2 is False:
        raise ValueError("invalid signature encoding")
    s2 = [c % q for c in s2]
    return salt + _words(falcon_compact(s2))


def main(argv):
    cmd, version, i = argv[1], argv[2], int(argv[3])
    if version not in XOF:
        raise SystemExit("unknown version " + version)
    if cmd == "pk":
        out = pk_abi(version, i)
    elif cmd == "sign":
        out = sign(version, i, bytes.fromhex(argv[4].removeprefix("0x")))
    else:
        raise SystemExit("unknown command " + cmd)
    sys.stdout.write("0x" + out.hex())


if __name__ == "__main__":
    main(sys.argv)
