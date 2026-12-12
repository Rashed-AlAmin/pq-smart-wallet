"""PQ-Bench ML-DSA-44 test-vector signer: a thin wrapper around the PINNED upstream ZKNox reference code.

It contains no cryptography of its own. Key derivation, signing and key expansion all come from
lib/ETHDILITHIUM/pythonref (dilithium_py) at the submodule commit. The expanded-key encoding repeats
upstream's prepare_pk_for_deployment.py line for line. That file runs argv code at import time,
so it cannot be imported.

  .venv/bin/python -I bench/vectors/mldsa_signer.py pk   <version> <i>
  .venv/bin/python -I bench/vectors/mldsa_signer.py sign <version> <i> <0x-digest32>
version: "mldsa44" (FIPS 204: SHAKE256/SHAKE128) or "ethdilithium" (Keccak-PRNG for both XOFs).
Keys: 32-byte seed = SHAKE256("PQ-BENCH/v1/<version>/key-<i>"), a public TEST seed.
Signing: deterministic (FIPS 204 rnd = 0^32), empty context, which matches the contracts' ERC-7913 path
(mPrime = 0x00 || 0x00 || m).
Output: one 0x-hex line.
  pk   -> abi.encode(bytes aHat, bytes tr, bytes t1), the expanded key that setKey stores in SSTORE2
  sign -> the raw 2,420-byte signature c~ || z || h
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib", "ETHDILITHIUM", "pythonref"))

from Crypto.Hash import SHAKE256  # noqa: E402
from dilithium_py.dilithium.default_parameters import Dilithium2 as D  # noqa: E402
from dilithium_py.keccak_prng.keccak_prng_wrapper import Keccak256PRNG  # noqa: E402
from dilithium_py.shake.shake_wrapper import shake128, shake256  # noqa: E402
from eth_abi import encode  # noqa: E402

XOFS = {"mldsa44": (shake256, shake128), "ethdilithium": (Keccak256PRNG, Keccak256PRNG)}


def keys(version, i):
    xof, xof2 = XOFS[version]
    seed = SHAKE256.new("PQ-BENCH/v1/{}/key-{}".format(version, i).encode()).read(32)
    return D.key_derive(seed, _xof=xof, _xof2=xof2)


def pk_expanded(version, i):
    xof, xof2 = XOFS[version]
    pk, _ = keys(version, i)
    rho, t1 = D._unpack_pk(pk)
    a_hat = D._expand_matrix_from_seed(rho, _xof=xof2)
    tr = D._h(pk, 64, _xof=xof)
    t1 = t1.scale(1 << D.d).to_ntt()
    a_hat_compact = [[[int(v) for v in col] for col in row] for row in a_hat.compact_256(32)]
    t1_compact = [[int(v) for v in row[0]] for row in t1.compact_256(32)]
    a_enc = encode(["uint256[][][]"], [a_hat_compact])
    t1_enc = encode(["uint256[][]"], [t1_compact])
    return encode(["bytes", "bytes", "bytes"], [a_enc, bytes(tr), t1_enc])


def sign(version, i, digest):
    assert len(digest) == 32
    xof, xof2 = XOFS[version]
    pk, sk = keys(version, i)
    sig = D.sign(sk, digest, deterministic=True, _xof=xof, _xof2=xof2)
    assert D.verify(pk, digest, sig, _xof=xof, _xof2=xof2)
    assert len(sig) == 2420
    return sig


def main(argv):
    cmd, version, i = argv[1], argv[2], int(argv[3])
    if version not in XOFS:
        raise SystemExit("unknown version " + version)
    if cmd == "pk":
        out = pk_expanded(version, i)
    elif cmd == "sign":
        out = sign(version, i, bytes.fromhex(argv[4].removeprefix("0x")))
    else:
        raise SystemExit("unknown command " + cmd)
    sys.stdout.write("0x" + out.hex())


if __name__ == "__main__":
    main(sys.argv)
