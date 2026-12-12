# Demo page: design

Status: plan only. Nothing built. One static `index.html` plus ES modules loaded from a pinned CDN with SRI hashes. No npm install, no bundler, no backend.

## What the visitor sees (one screen)

1. **Generate PQ key.** A Falcon-512 / ML-DSA-44 keypair is made in the browser, and the public key is shown (truncated). A banner says: "Testnet demo key, lives in this tab only."
2. **Sign.** The visitor types a message; the page hashes it to a 32-byte digest and signs it with the PQ key. The signature is shown with its size in bytes next to a 65-byte ECDSA signature.
3. **Verify on Sepolia (free).** The page sends an `eth_call` to the deployed verifier with `(pk, digest, sig)`, shows ✅/❌, and shows `eth_estimateGas` for the same call. No wallet, no ETH and no transaction are needed.
4. **Tamper.** A button flips one bit of the sig and re-verifies, so the visitor sees ❌. This is the correctness gate, live.
5. **Gas next to ECDSA.** A bar chart compares the visitor's live estimate with the benchmark table (RESULTS.md, embedded as JSON at build time and labelled "measured by PQ-Bench at commit …").
6. **Optional: send for real.** Connect an injected wallet (Sepolia only, chainId check) and send a UserOp through PQAccount. This is hidden behind a toggle and needs a funded testnet account.

## Key decisions / open points for the manager

- **Free verify path first.** Steps 1–5 use only `eth_call` and `eth_estimateGas` via a public Sepolia RPC. That means no faucet, no key, and no cost, which keeps the brief's "ask before faucet/wallet/API key" rule untouched for the core demo.
- **Signer/variant match (blocker to check in phase 1).** The browser signer must produce exactly the variant the on-chain verifier checks. The candidate is `@noble/post-quantum` (MIT, pure JS) for **NIST ML-DSA-44** (and Falcon-512 *if* the pinned version includes it, still to be verified). The **ETH-variants (ETHFALCON, ETHDilithium) use Keccak-based hashing that noble does not implement**. Options: (a) the demo uses the NIST variants (higher gas, but honest); (b) the ETH-variant signer runs only in a pre-generated mode, where signatures are made offline with the ZKNox signer and the page verifies them; (c) a WASM build of the ZKNox signer, which needs a build and so isn't before phase 1. **Recommendation: (a) live and (b) as a toggle.**
- **Which verifier addresses.** Either our own deployments (which needs a faucet wallet, so we ask first) or ZKNox/Kohaku's published Sepolia deployments (no cost, but the page must state that they are not ours and give their commit). Recommendation: start with theirs for the free path, labelled, and switch to ours when the faucet is approved.
- **RPC.** Use a public Sepolia endpoint with no API key. The URL is configurable in a `<meta>` tag. If it rate-limits, we fall back to the "results only" view.

## Constraints

- One HTML file + `demo.js` + `style.css`, all under ~50 KB of our own code. Libraries come from jsdelivr at exact versions with `integrity=` SRI.
- Works on a phone (single column). Light and dark themes.
- Footer on every view: "Research demo, not audited. Testnet only." plus credits (ZKNox, Kohaku, noble).
- Hosting is GitHub Pages from `/demo`, **only once the repo goes public** (Rashed's call).

## Not in scope

Mainnet, real funds, storing keys (no localStorage for secret keys), custom crypto, and analytics.
