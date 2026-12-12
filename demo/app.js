// PQ-Bench Live: sign in the browser, verify on Sepolia via eth_call state override. No transaction, no wallet.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { expandPublicKey } from './vendor/utils_mldsa.js';
import { hex, unhex, concat, callData, decodeWords, mldsaKeyBlob } from './abi.js';

const SEPOLIA = 11155111n;
// scratch addresses that exist only inside our eth_call (state override)
const A = {
  key: '0x00000000000000000000000000000000000fa1c0',
  verifier: '0x0000000000000000000000000000000000fa1c01',
  harness: '0x0000000000000000000000000000000000fa1c02',
  noop: '0x0000000000000000000000000000000000fa1c03',
  probe: '0x00000000000000000000000000000000000c0de1',
};
// = 16,777,216, the per-transaction gas cap of EIP-7825 (Osaka, live on Sepolia). Some RPC backends apply it to eth_call
// even when more is requested, so the page asks for exactly this and measures ONE (cold) verification per call.
const CALL_GAS = '0x1000000';
const LABELS = {
  'ecdsa-k1': 'ECDSA secp256k1', ethfalcon: 'ETHFALCON', 'falcon-512': 'Falcon-512',
  ethdilithium: 'ETHDilithium', 'mldsa-44': 'ML-DSA-44',
};

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const sel = (sig) => hex(keccak_256(enc.encode(sig)).slice(0, 4));
const fmt = (n) => Number(n).toLocaleString('en-US');

let B; // bundle
let rpcOk = false;
const state = { live: null, sig: null, digest: null, scheme: null, keyCode: null, keyArg: null, verifier: null, lastLive: null };

function setStatus(el, text, cls) { el.textContent = text; el.className = 'status' + (cls ? ' ' + cls : ''); }

async function rpc(method, params) {
  const url = currentRpc();
  let res;
  try {
    res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }) });
  } catch (e) { throw new Error(`network error talking to ${url}: ${e.message}`); }
  if (!res.ok) throw new Error(`${url} answered HTTP ${res.status}`);
  const j = await res.json();
  if (j.error) throw new Error(`${j.error.message || 'RPC error'} (code ${j.error.code})`);
  return j.result;
}

function currentRpc() { return $('rpc-custom').value.trim() || $('rpc').value; }

async function checkRpc() {
  rpcOk = false; updateButtons();
  const st = $('rpc-status');
  setStatus(st, 'Checking…');
  $('rpc-help').hidden = true;
  try {
    const chain = BigInt(await rpc('eth_chainId', []));
    if (chain !== SEPOLIA) throw new Error(`this RPC is chain ${chain}, not Sepolia (${SEPOLIA})`);
    // state-override probe: code that returns 0x42
    const r = await rpc('eth_call', [{ to: A.probe, data: '0x' }, 'latest', { [A.probe]: { code: '0x604260005260206000f3' } }]);
    if (!r || BigInt(r) !== 0x42n) throw new Error('it ignored the state override (returned ' + r + ')');
    rpcOk = true;
    setStatus(st, '✓ Sepolia, and state overrides work.', 'ok');
  } catch (e) {
    setStatus(st, '✗ This RPC cannot run the demo: ' + e.message, 'bad');
    $('rpc-help').hidden = false; $('rpc-help').open = true;
  }
  updateButtons();
}

function updateButtons() {
  const haveSig = !!state.sig;
  $('verify').disabled = !(rpcOk && haveSig);
  $('tamper').disabled = !(rpcOk && haveSig);
  $('witness').disabled = !rpcOk;
  const live = $('scheme').value === 'live-mldsa-44';
  $('sign').disabled = live && !state.live;
}

// ---------------------------------------------------------------- signing
function onScheme() {
  const v = $('scheme').value;
  const live = v === 'live-mldsa-44';
  $('live-box').hidden = !live;
  $('vector-note').hidden = live;
  state.sig = null; $('sig-info').textContent = ''; $('result').innerHTML = '';
  renderVerifyYourself();
  updateButtons();
}

function keygen() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  seed.fill(0);
  const blob = mldsaKeyBlob(expandPublicKey(publicKey));
  state.live = { publicKey, secretKey, keyCode: hex(concat(new Uint8Array([0]), blob)) };
  $('key-info').textContent = `public key ${publicKey.length} B, expanded on-chain form ${blob.length.toLocaleString()} B (${hex(publicKey).slice(0, 18)}…)`;
  updateButtons();
}

function sign() {
  const v = $('scheme').value;
  if (v === 'live-mldsa-44') {
    const msg = $('msg').value;
    const digest = keccak_256(enc.encode(msg));
    const sig = ml_dsa44.sign(digest, state.live.secretKey);
    if (!ml_dsa44.verify(sig, digest, state.live.publicKey)) throw new Error('local self-check failed');
    Object.assign(state, { sig, digest, scheme: 'mldsa-44', verifier: 'ZKNOX_dilithium', keyCode: state.live.keyCode, keyArg: A.key });
  } else {
    const vec = B.vectors[v];
    const digest = keccak_256(enc.encode(B.message));
    if (hex(digest) !== B.digest) throw new Error('bundle digest does not match keccak256(message)');
    Object.assign(state, { sig: unhex(vec.sig), digest, scheme: v, verifier: vec.verifier,
      keyCode: vec.keyCode, keyArg: vec.keyCode ? A.key : vec.key });
  }
  $('sig-info').textContent = `signature ${state.sig.length.toLocaleString()} B (ECDSA: 65 B) · digest ${hex(state.digest).slice(0, 18)}…`;
  $('result').innerHTML = '';
  renderVerifyYourself();
  updateButtons();
}

// ---------------------------------------------------------------- verify
async function measure(sigBytes) {
  const code = B.code[state.verifier].runtime;
  // in-page integrity check: what we inject is exactly what the "verify this yourself" box names
  if (hex(keccak_256(unhex(code))) !== B.code[state.verifier].keccak256) throw new Error('verifier bytecode hash mismatch');
  const overrides = {
    [A.harness]: { code: B.code.Harness.runtime },
    [A.verifier]: { code },
    [A.noop]: { code: B.code.NoopVerifier.runtime },
  };
  if (state.keyCode) overrides[A.key] = { code: state.keyCode };
  const sigM = sel('measure(address,bytes,bytes32,bytes)');
  const args = (target) => [{ t: 'address', v: target }, { t: 'bytes', v: state.keyArg }, { t: 'bytes32', v: state.digest }, { t: 'bytes', v: sigBytes }];
  const [rv, rn] = await Promise.all([
    rpc('eth_call', [{ to: A.harness, data: callData(sigM, args(A.verifier)), gas: CALL_GAS }, 'latest', overrides]),
    rpc('eth_call', [{ to: A.harness, data: callData(sigM, args(A.noop)), gas: CALL_GAS }, 'latest', overrides]),
  ]);
  const [ok, reverted, cold] = decodeWords(rv);
  const [nok, , ncold] = decodeWords(rn);
  if (nok !== 1n) throw new Error('the no-op baseline call failed, so the gas figure would be meaningless');
  return { ok: ok === 1n, reverted: reverted === 1n, cold: cold - ncold };
}

async function doVerify(tamper) {
  const out = $('result');
  out.innerHTML = '<p>Asking a Sepolia node…</p>';
  try {
    let sigBytes = state.sig, note = '';
    if (tamper) {
      sigBytes = state.sig.slice();
      const pos = Math.floor(sigBytes.length / 2);
      sigBytes[pos] ^= 0x01;
      note = `bit 0 of byte ${pos} flipped`;
    }
    const r = await measure(sigBytes);
    const expectOk = !tamper;
    const surprising = r.ok !== expectOk;
    out.innerHTML = `
      <p class="verdict ${r.ok ? 'ok' : 'bad'}">${r.ok ? '✓ valid signature' : '✗ rejected'}${r.reverted ? ' (the verifier reverted)' : ''}${note ? ' · ' + note : ''}</p>
      ${surprising ? '<p class="status bad">Unexpected result: please report it.</p>' : ''}
      <dl>
        <dt>scheme</dt><dd>${LABELS[state.scheme]}</dd>
        <dt>verify gas, cold</dt><dd>${fmt(r.cold)}${r.ok ? '' : ' <span class="small">(gas spent rejecting it)</span>'}</dd>
        ${r.ok ? `<dt>ECDSA, same method</dt><dd>${fmt(B.results['ecdsa-k1'].verify_exec_cold_median)} (×${(Number(r.cold) / B.results['ecdsa-k1'].verify_exec_cold_median).toFixed(0)})</dd>` : ''}
      </dl>
      <p class="small">Gas = one cold verifier call, minus an identical call to a no-op verifier, measured by the pinned <code>Harness</code>. Each call is capped at 16,777,216 gas (the EIP-7825 per-transaction cap), which every scheme here fits under.</p>`;
    if (!tamper && r.ok) { state.lastLive = { scheme: state.scheme, gas: Number(r.cold) }; renderBars(); }
  } catch (e) {
    out.innerHTML = `<p class="status bad">✗ Could not verify: ${escapeHtml(e.message)}</p>`;
  }
}

async function doWitness() {
  const out = $('witness-result');
  out.innerHTML = '<p>Calling the deployed contract…</p>';
  try {
    const w = B.witness;
    const data = callData(sel('verify(bytes,bytes32,bytes)'), [{ t: 'bytes', v: w.keyInline }, { t: 'bytes32', v: B.digest }, { t: 'bytes', v: w.sig }]);
    const [ret, est] = await Promise.all([
      rpc('eth_call', [{ to: w.address, data }, 'latest']),
      rpc('eth_estimateGas', [{ to: w.address, data }]),
    ]);
    const ok = ret.slice(0, 10).toLowerCase() === sel('verify(bytes,bytes32,bytes)');
    out.innerHTML = `
      <p class="verdict ${ok ? 'ok' : 'bad'}">${ok ? '✓ the deployed contract accepts the pre-signed ETHFALCON vector' : '✗ the deployed contract rejected it'}</p>
      <dl>
        <dt>contract</dt><dd class="mono">${w.address}</dd>
        <dt>estimateGas</dt><dd>${fmt(BigInt(est))} <span class="small">(the whole transaction: 21,000 base + calldata + execution, on an older build, so not comparable to the bench)</span></dd>
        <dt>source</dt><dd class="small">${escapeHtml(w.source)}</dd>
      </dl>`;
  } catch (e) {
    out.innerHTML = `<p class="status bad">✗ Could not reach the deployed contract: ${escapeHtml(e.message)}</p>`;
  }
}

// ---------------------------------------------------------------- views
function renderBars() {
  const R = B.results;
  const rows = ['ecdsa-k1', 'ethfalcon', 'falcon-512', 'ethdilithium', 'mldsa-44'].map((s) => ({
    s, label: LABELS[s] + ' (bench)', v: R[s].verify_exec_cold_median, cls: s === 'ecdsa-k1' ? 'base' : '' }));
  if (state.lastLive) rows.push({ s: 'live', label: LABELS[state.lastLive.scheme] + ' (you, live)', v: state.lastLive.gas, cls: 'live' });
  const max = Math.max(...rows.map((r) => r.v));
  $('bars').innerHTML = rows.map((r) => `
    <div class="bar ${r.cls}"><span>${r.label}</span>
      <span class="track"><span class="fill" style="width:${(100 * r.v / max).toFixed(2)}%"></span></span>
      <span class="num">${fmt(r.v)}</span></div>`).join('') +
    '<p class="small">Verify-call gas, cold, net of call overhead: the same metric as the live result above. Bench settings: ' +
    `solc ${B.settings.solc}, ${B.settings.optimizer_runs} runs, ${B.settings.evm_version}.</p>`;
}

function renderVerifyYourself() {
  const v = $('scheme').value === 'live-mldsa-44' ? 'ZKNOX_dilithium' : B.vectors[$('scheme').value].verifier;
  const c = B.code[v], h = B.code.Harness;
  const repoUrl = c.repo === 'ETHFALCON' ? 'https://github.com/ZKNoxHQ/ETHFALCON' : c.repo === 'ETHDILITHIUM' ? 'https://github.com/ZKNoxHQ/ETHDILITHIUM' : null;
  $('verify-yourself').innerHTML = `
    <dl>
      <dt>injected verifier</dt><dd><code>${v}</code>, ${c.bytes.toLocaleString()} B</dd>
      <dt>keccak256(runtime)</dt><dd class="mono">${c.keccak256}</dd>
      <dt>source</dt><dd><code>${c.source}</code> @ ${repoUrl ? `<a href="${repoUrl}/tree/${c.commit}">${c.commit.slice(0, 10)}</a>` : `<code>${c.commit.slice(0, 10)}</code>`}</dd>
      <dt>compiler</dt><dd>solc ${B.settings.solc}, optimizer ${B.settings.optimizer_runs} runs, evm ${B.settings.evm_version}, via_ir ${B.settings.via_ir}; ${escapeHtml(B.forge)}</dd>
      <dt>harness</dt><dd class="mono">${h.keccak256}</dd>
      <dt>reproduce</dt><dd><code>${c.reproduce}</code> in the pq-smart-wallet repo at commit <code>${B.pins['pq-wallet'].slice(0, 10)}</code></dd>
    </dl>
    <p class="small">The page checks keccak256 of the bytecode it injects against this hash before every call.</p>`;
}

function escapeHtml(s) { return String(s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch])); }

async function init() {
  try {
    const r = await fetch('assets/bundle.json');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    B = await r.json();
  } catch (e) {
    document.querySelector('main').innerHTML = `<section><p class="status bad">✗ Could not load assets/bundle.json: ${escapeHtml(e.message)}</p></section>`;
    return;
  }
  $('rpc').innerHTML = B.rpcs.map((u) => `<option>${u}</option>`).join('');
  $('rpc-list').innerHTML = B.rpcs.map((u) => `<li><code>${u}</code></li>`).join('') + `<li class="small">(checked ${B.generated}; public endpoints change)</li>`;
  $('vector-msg').textContent = B.message;
  $('rpc-check').onclick = checkRpc;
  $('rpc').onchange = checkRpc;
  $('scheme').onchange = onScheme;
  $('keygen').onclick = () => { try { keygen(); } catch (e) { $('key-info').textContent = '✗ ' + e.message; } };
  $('sign').onclick = () => { try { sign(); } catch (e) { $('sig-info').textContent = '✗ ' + e.message; } };
  $('verify').onclick = () => doVerify(false);
  $('tamper').onclick = () => doVerify(true);
  $('witness').onclick = doWitness;
  onScheme();
  renderBars();
  checkRpc();
}
init();
