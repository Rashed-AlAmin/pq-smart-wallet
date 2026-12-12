"""Mutation ledger for PQDelegate7702: apply each mutation to the contract, run the D-gate, restore.
Run from repo root: python3 bench/mutate_delegate.py  (needs FOUNDRY_PROFILE=bench deps: .venv + forge on PATH).
Commit first: the file is restored from memory in a finally block, but git is the real safety net."""
import subprocess, sys, re
F="contracts/PQDelegate7702.sol"  # mutated in place, ALWAYS restored in finally
orig=open(F).read()
M={
 'DM1 hybrid skips ECDSA': ('if (err != ECDSA.RecoverError.NoError || rec != address(this)) return SIG_VALIDATION_FAILED;', 'rec; err;'),
 'DM2 bind/rotate skip the PQ proof (_bindKey)': ('if (!_pqValid(verifier, key, bindDigest(verifier, key), proofSig)) revert BadProof();', ''),
 'DM3 setPQKey ignores mode': ('        if (l.mode != Mode.UNSET) revert WrongMode(l.mode);\n        _bindKey(l, verifier, key, proofSig);', '        _bindKey(l, verifier, key, proofSig);'),
 'DM4 execute allows self': ('    function execute(address dest, uint256 value, bytes calldata data) external {\n        if (msg.sender != address(entryPoint)) revert NotEntryPoint();', '    function execute(address dest, uint256 value, bytes calldata data) external {\n        if (msg.sender != address(entryPoint) && msg.sender != address(this)) revert NotEntryPoint();'),
 'DM5 PQ_ONLY accepts ECDSA alone': ('        return _pqValidMem(l.verifier, l.pqKey, h, pqSig) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;', '        if (m == Mode.PQ_ONLY) { (address r2, ECDSA.RecoverError e2,) = ECDSA.tryRecover(h, ecdsaSig); if (e2 == ECDSA.RecoverError.NoError && r2 == address(this)) return SIG_VALIDATION_SUCCESS; }\n        return _pqValidMem(l.verifier, l.pqKey, h, pqSig) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;'),
 'DM6 bind digest omits account': ('abi.encode(BIND_TAG, block.chainid, address(this), address(verifier), keccak256(key))', 'abi.encode(BIND_TAG, block.chainid, address(verifier), keccak256(key))'),
 'DM7 setPQKey callable by anyone': ('if (msg.sender != address(this)) revert NotSelf();', ''),
 'DM8 killswitch reachable directly by EOA': ('    function enablePQOnly() external {\n        if (msg.sender != address(entryPoint)) revert NotEntryPoint();', '    function enablePQOnly() external {\n        if (msg.sender != address(entryPoint) && msg.sender != address(this)) revert NotEntryPoint();'),
 'DM10 no verifier codehash check (M-1)': ('        if (address(l.verifier).codehash != l.verifierCodeHash) return SIG_VALIDATION_FAILED;', ''),
 'DM11 rotateKey callable by the EOA (M-1)': ('    function rotateKey(IPQVerifier newVerifier, bytes calldata newKey, bytes calldata newProofSig) external {\n        if (msg.sender != address(entryPoint)) revert NotEntryPoint();', '    function rotateKey(IPQVerifier newVerifier, bytes calldata newKey, bytes calldata newProofSig) external {\n        if (msg.sender != address(entryPoint) && msg.sender != address(this)) revert NotEntryPoint();'),
 'DM13 rotateKey allowed in UNSET (M-1)': ('        if (l.mode == Mode.UNSET) revert WrongMode(l.mode);\n        _bindKey', '        _bindKey'),
 'DM14 no ERC-721 receiver hook (L-2)': ('    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {\n        return this.onERC721Received.selector;\n    }', ''),
 'DM15 no ERC-1155 batch hook (L-2)': ('        return this.onERC1155BatchReceived.selector;', '        return bytes4(0);'),
 'DM16 validation reads another contract storage (L-3)': ('        if (m == Mode.UNSET) return SIG_VALIDATION_FAILED;', '        if (m == Mode.UNSET) return SIG_VALIDATION_FAILED;\n        if (entryPoint.getNonce(address(this), 0) == type(uint256).max) return SIG_VALIDATION_FAILED;'),
 'DM9 UNSET accepts ECDSA alone (decoded)': ("        if (m == Mode.UNSET) return SIG_VALIDATION_FAILED;\n        // M-1: the verifier's code must be exactly what was bound (EXTCODEHASH is allowed in ERC-7562 validation)\n        if (address(l.verifier).codehash != l.verifierCodeHash) return SIG_VALIDATION_FAILED;\n        (bool decoded, bytes memory ecdsaSig, bytes memory pqSig) = _split(sig);\n        if (!decoded) return SIG_VALIDATION_FAILED;\n        if (m == Mode.HYBRID) {", "        // M-1: the verifier's code must be exactly what was bound (EXTCODEHASH is allowed in ERC-7562 validation)\n        if (address(l.verifier).codehash != l.verifierCodeHash) return SIG_VALIDATION_FAILED;\n        (bool decoded, bytes memory ecdsaSig, bytes memory pqSig) = _split(sig);\n        if (!decoded) return SIG_VALIDATION_FAILED;\n        if (m == Mode.UNSET) { (address r3, ECDSA.RecoverError e3,) = ECDSA.tryRecover(h, ecdsaSig); return (e3 == ECDSA.RecoverError.NoError && r3 == address(this)) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED; }\n        if (m == Mode.HYBRID) {"),
}
try:
    for name,(a,b) in M.items():
        assert orig.count(a)==1, name
        open(F,'w').write(orig.replace(a,b))
        r=subprocess.run(['forge','test','--match-contract','Delegate7702Test','--no-match-test','gas','-j','1'],capture_output=True,text=True,env={**__import__('os').environ,'FOUNDRY_PROFILE':'bench'})
        fails=sorted(set(re.findall(r'\[FAIL[^\]]*\] (test_\w+)',r.stdout)))
        if 'Compiler run failed' in r.stdout+r.stderr: fails=['COMPILE ERROR']
        print(f"{name:38} -> {'CAUGHT by ' + ', '.join(f.replace('test_','') for f in fails) if fails else '*** NOT CAUGHT ***'}", flush=True)
finally:
    open(F,'w').write(orig)
