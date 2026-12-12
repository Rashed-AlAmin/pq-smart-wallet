# 90-second walkthrough (what to say while clicking)

Target length about 220 spoken words. All numbers are from bench/RESULTS.md or a live run on 2026-12-13. Read them off the screen rather than memorising them.

**0:00, page open.** "Quantum computers would break the ECDSA signatures that protect every Ethereum account. Post-quantum signatures exist, so the real question is what they cost on-chain today. This page measures that live, for free, and nothing is installed or sent."

**0:10, Connection shows ✓.** "It talks to a normal Sepolia node. I deploy nothing. The pinned verifier code is placed into one read-only call, and the label says exactly that."

**0:20, Generate ML-DSA-44 key → Sign.** "This is NIST's new standard, ML-DSA. The key is made in my browser. The signature is 2,420 bytes, against 65 for ECDSA."

**0:35, Verify.** "Valid. Checking it cost about 8.3 million gas. ECDSA costs about 4 thousand, so that's roughly two thousand times more."

**0:45, Flip one bit and verify.** "One flipped bit and it's rejected. It's really checking."

**0:55, scroll to the bars.** "Here are all the schemes, measured the same way. The Keccak-based Falcon variant is the cheapest at about 1.3 million. That's still hundreds of times ECDSA, but it fits in one transaction."

**1:10, Second witness.** "And this is a real contract deployed on Sepolia, ZKNox's verifier for the Ethereum Foundation's Kohaku project. It accepts the same signature. It's an older build, and the page says so."

**1:20, Verify this yourself box.** "Every byte the page injects has its hash, its commit and its compiler settings right here. One command reproduces it. My paper measured how hard this migration is inside clients; this measures what it costs on-chain."

Do not say "quantum-safe wallet" without "research demo", and do not claim mainnet or audits.
