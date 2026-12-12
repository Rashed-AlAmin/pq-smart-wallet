"""Mutation ledger for PQDelegate7702: apply each mutation to the contract, run the D-gate, restore.
Run from repo root: python3 bench/mutate_delegate.py  (needs FOUNDRY_PROFILE=bench deps: .venv + forge on PATH).
Commit first: the file is restored from memory in a finally block, but git is the real safety net."""
import subprocess, sys, re
F="contracts/PQDelegate7702.sol"  # mutated in place, ALWAYS restored in finally
orig=open(F).read()
M={
 'DM1 hybrid skips ECDSA': ('if (err != ECDSA.RecoverError.NoError || rec != address(this)) return SIG_VALIDATION_FAILED;', 'rec; err;'),
 'DM2 setPQKey ignores proof': ('if (!_pqValid(verifier, key, bindDigest(verifier, key), proofSig)) revert BadProof();', ''),
 'DM3 setPQKey ignores mode': ('if (l.mode != Mode.UNSET) revert WrongMode(l.mode);\n        if (!_pqValid', 'if (!_pqValid'),
 'DM4 execute allows self': ('    function execute(address dest, uint256 value, bytes calldata data) external {\n        if (msg.sender != address(entryPoint)) revert NotEntryPoint();', '    function execute(address dest, uint256 value, bytes calldata data) external {\n        if (msg.sender != address(entryPoint) && msg.sender != address(this)) revert NotEntryPoint();'),
 'DM5 PQ_ONLY accepts ECDSA alone': ('        return _pqValidMem(l.verifier, l.pqKey, h, pqSig) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;', '        if (m == Mode.PQ_ONLY) { (address r2, ECDSA.RecoverError e2,) = ECDSA.tryRecover(h, ecdsaSig); if (e2 == ECDSA.RecoverError.NoError && r2 == address(this)) return SIG_VALIDATION_SUCCESS; }\n        return _pqValidMem(l.verifier, l.pqKey, h, pqSig) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;'),
 'DM6 bind digest omits account': ('abi.encode(BIND_TAG, block.chainid, address(this), address(verifier), keccak256(key))', 'abi.encode(BIND_TAG, block.chainid, address(verifier), keccak256(key))'),
 'DM7 setPQKey callable by anyone': ('if (msg.sender != address(this)) revert NotSelf();', ''),
 'DM8 killswitch reachable directly by EOA': ('    function enablePQOnly() external {\n        if (msg.sender != address(entryPoint)) revert NotEntryPoint();', '    function enablePQOnly() external {\n        if (msg.sender != address(entryPoint) && msg.sender != address(this)) revert NotEntryPoint();'),
 'DM9 UNSET accepts ECDSA alone (decoded)': ('        if (m == Mode.UNSET) return SIG_VALIDATION_FAILED;\n        (bool decoded, bytes memory ecdsaSig, bytes memory pqSig) = _split(sig);\n        if (!decoded) return SIG_VALIDATION_FAILED;', '        (bool decoded, bytes memory ecdsaSig, bytes memory pqSig) = _split(sig);\n        if (!decoded) return SIG_VALIDATION_FAILED;\n        if (m == Mode.UNSET) { (address r3, ECDSA.RecoverError e3,) = ECDSA.tryRecover(h, ecdsaSig); return (e3 == ECDSA.RecoverError.NoError && r3 == address(this)) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED; }'),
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
