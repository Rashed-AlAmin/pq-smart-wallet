"""Build demo/assets/bundle.json and the import map inside demo/index.html.

Everything the page injects into eth_call comes from here, generated from the PINNED submodules. Nothing is hand-copied.
  - runtime bytecode (forge inspect ... deployedBytecode) + keccak256 + source@commit + compiler settings
  - pre-signed vectors (pinned upstream signers; ECDSA via `cast wallet sign --no-hash`)
  - bench results (bench/report/raw/*.json)
  - the Kohaku "second witness" (their deployed, older ETHFALCON verifier on Sepolia)
  - import map with SHA-384 integrity for every noble module the page loads from jsdelivr

Run from the repo root:  .venv/bin/python -I demo/build_assets.py <dir-with-extracted-noble-packages>
(the noble dir holds node_modules/@noble/{post-quantum,hashes,curves,ciphers} extracted from the npm tarballs;
 its files are hashed locally and spot-checked against the CDN.)
"""

import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

from Crypto.Hash import keccak

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORGE = os.path.expanduser("~/.foundry/bin/forge")
CAST = os.path.expanduser("~/.foundry/bin/cast")
PY = os.path.join(ROOT, ".venv", "bin", "python")

NOBLE = {"post-quantum": "0.7.1", "hashes": "2.4.0", "curves": "2.4.0", "ciphers": "2.4.0"}
ENTRY = [("post-quantum", "ml-dsa.js"), ("hashes", "sha3.js")]
CDN = "https://cdn.jsdelivr.net/npm/@noble/{pkg}@{ver}/{path}"

DEMO_MSG = "PQ-Bench demo: pre-signed test vector"
KOHAKU_ETHFALCON = "0x328C56D41FeEA925c718D1ebBEDd5481E363de9C"
RPCS = [  # tested 2026-12-13: eth_call state override + CORS + an ML-DSA-sized call (about 40 KB overrides, 17M gas)
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://sepolia.gateway.tenderly.co",
    "https://rpc.sepolia.ethpandaops.io",
]


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, cwd=ROOT, **kw).stdout.strip()


def k256(b):
    h = keccak.new(digest_bits=256)
    h.update(b)
    return "0x" + h.hexdigest()


def commit(path):
    return run(["git", "-C", path, "rev-parse", "HEAD"])


def runtime(contract):
    out = run([FORGE, "inspect", contract, "deployedBytecode"]).splitlines()[-1]
    assert re.fullmatch(r"0x[0-9a-f]+", out), contract
    return out


def signer(script, version, cmd, i, digest=None):
    args = [PY, "-I", script, cmd, version, str(i)] + ([digest] if digest else [])
    return run(args)


def main():
    noble_dir = sys.argv[1]
    settings = {"solc": "0.8.30", "optimizer_runs": 200, "evm_version": "prague", "via_ir": False}
    forge_version = run([FORGE, "--version"]).splitlines()[0]
    pins = {
        "pq-wallet": commit("."),
        "ETHFALCON": commit("lib/ETHFALCON"),
        "ETHDILITHIUM": commit("lib/ETHDILITHIUM"),
    }

    contracts = {
        "Harness": ("bench/src/Harness.sol", "pq-wallet"),
        "NoopVerifier": ("bench/src/NoopVerifier.sol", "pq-wallet"),
        "ECDSAk1Adapter": ("bench/src/adapters/ECDSAk1Adapter.sol", "pq-wallet"),
        "ZKNOX_ethfalcon": ("lib/ETHFALCON/src/ZKNOX_ethfalcon.sol", "ETHFALCON"),
        "ZKNOX_falcon": ("lib/ETHFALCON/src/ZKNOX_falcon.sol", "ETHFALCON"),
        "ZKNOX_dilithium": ("lib/ETHDILITHIUM/src/ZKNOX_dilithium.sol", "ETHDILITHIUM"),
        "ZKNOX_ethdilithium": ("lib/ETHDILITHIUM/src/ZKNOX_ethdilithium.sol", "ETHDILITHIUM"),
    }
    code = {}
    for name, (src, repo) in contracts.items():
        rt = runtime(name)
        code[name] = {
            "runtime": rt,
            "keccak256": k256(bytes.fromhex(rt[2:])),
            "bytes": len(rt) // 2 - 1,
            "source": src,
            "repo": repo,
            "commit": pins[repo],
            "reproduce": f"forge inspect {name} deployedBytecode | cast keccak",
        }

    digest = k256(DEMO_MSG.encode())
    vectors = {}
    # ECDSA baseline: same seeded key 0 as the bench (keccak("PQ-BENCH/v1/ecdsa-k1/key-", uint256(0)) mod n)
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    sk = int(k256(b"PQ-BENCH/v1/ecdsa-k1/key-" + (0).to_bytes(32, "big"))[2:], 16) % n
    skh = "0x%064x" % sk
    pub = run([CAST, "wallet", "public-key", "--private-key", skh])
    sig = run([CAST, "wallet", "sign", "--no-hash", "--private-key", skh, digest])
    vectors["ecdsa-k1"] = {"verifier": "ECDSAk1Adapter", "key": pub, "keyCode": None, "sig": sig,
                           "signedBy": "cast wallet sign --no-hash (RFC 6979)"}
    for scheme, script, version, verifier in [
        ("ethfalcon", "bench/vectors/falcon_signer.py", "ethfalcon", "ZKNOX_ethfalcon"),
        ("falcon-512", "bench/vectors/falcon_signer.py", "falcon", "ZKNOX_falcon"),
        ("ethdilithium", "bench/vectors/mldsa_signer.py", "ethdilithium", "ZKNOX_ethdilithium"),
        ("mldsa-44", "bench/vectors/mldsa_signer.py", "mldsa44", "ZKNOX_dilithium"),
    ]:
        pk = signer(script, version, "pk", 0)
        vectors[scheme] = {
            "verifier": verifier,
            "keyCode": "0x00" + pk[2:],  # SSTORE2 layout: STOP byte, then the stored key
            "sig": signer(script, version, "sign", 0, digest),
            "signedBy": f"pinned upstream reference via {script} (deterministic, test key 0)",
        }
    # the Kohaku witness takes the ETHFALCON key INLINE (32 raw words): strip abi offset + length
    eth_pk = signer("bench/vectors/falcon_signer.py", "ethfalcon", "pk", 0)
    witness = {
        "label": "theirs, older build (Feb 2026, pre-audit)",
        "address": KOHAKU_ETHFALCON,
        "scheme": "ethfalcon",
        "source": "ethereum/kohaku packages/pq-account/deployments/deployments.json (ZKNOX_ETHFALCON_VERIFIER_V0_0_2)",
        "keyInline": "0x" + eth_pk[2 + 128:],
        "sig": vectors["ethfalcon"]["sig"],
    }

    results = {}
    for s in ["ecdsa-k1", "ethfalcon", "falcon-512", "ethdilithium", "mldsa-44"]:
        with open(os.path.join(ROOT, "bench/report/raw", s + ".json")) as f:
            results[s] = json.load(f)
    with open(os.path.join(ROOT, "bench/report/raw/delegate7702.json")) as f:
        results["delegate7702"] = json.load(f)

    # import map + integrity: crawl relative imports from the entry modules inside the extracted packages
    imap, integ, seen = {}, {}, set()
    for pkg, ver in NOBLE.items():
        imap[f"@noble/{pkg}/"] = CDN.format(pkg=pkg, ver=ver, path="")
    todo = list(ENTRY)
    while todo:
        pkg, path = todo.pop()
        if (pkg, path) in seen:
            continue
        seen.add((pkg, path))
        local = os.path.join(noble_dir, "node_modules", "@noble", pkg, path)
        data = open(local, "rb").read()
        integ[CDN.format(pkg=pkg, ver=NOBLE[pkg], path=path)] = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
        for spec in re.findall(rb"""(?:from|import)\s*['"]([^'"]+)['"]""", data):
            spec = spec.decode()
            if spec.startswith("."):
                todo.append((pkg, os.path.normpath(os.path.join(os.path.dirname(path), spec))))
            elif spec.startswith("@noble/"):
                p2, rest = spec[len("@noble/"):].split("/", 1)
                todo.append((p2, rest))
    # spot-check: the CDN serves exactly the npm files we hashed
    for url in list(integ)[:3]:
        body = urllib.request.urlopen(url, timeout=20).read()
        got = "sha384-" + base64.b64encode(hashlib.sha384(body).digest()).decode()
        assert got == integ[url], f"CDN file differs from npm tarball: {url}"

    bundle = {
        "generated": datetime.date.today().isoformat(),
        "forge": forge_version,
        "settings": settings,
        "pins": pins,
        "message": DEMO_MSG,
        "digest": digest,
        "code": code,
        "vectors": vectors,
        "witness": witness,
        "results": results,
        "rpcs": RPCS,
        "noble": NOBLE,
    }
    os.makedirs(os.path.join(ROOT, "demo/assets"), exist_ok=True)
    with open(os.path.join(ROOT, "demo/assets/bundle.json"), "w") as f:
        json.dump(bundle, f, indent=1)

    html_path = os.path.join(ROOT, "demo/index.html")
    html = open(html_path).read()
    block = json.dumps({"imports": imap, "integrity": integ}, indent=2)
    html = re.sub(r'(<script type="importmap">)(.*?)(</script>)', lambda m: m.group(1) + "\n" + block + "\n" + m.group(3), html, flags=re.S)
    open(html_path, "w").write(html)
    print(f"bundle: {len(json.dumps(bundle)) // 1024} KB, {len(integ)} integrity-pinned modules")


if __name__ == "__main__":
    main()
