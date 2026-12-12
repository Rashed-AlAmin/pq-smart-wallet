// Minimal ABI encoding/decoding for the demo's few call shapes. No crypto here.
// Encodes: uint256 (bigint), address, bytes32, bytes, uint256[] / uint256[][] / uint256[][][] (nested dynamic arrays).

export const hex = (u8) => '0x' + Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
export function unhex(h) {
  const s = h.startsWith('0x') ? h.slice(2) : h;
  if (s.length % 2) throw new Error('odd hex length');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
export function word(v) {
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 256n) throw new Error('uint256 out of range');
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}
const pad32 = (u8) => concat(u8, new Uint8Array((32 - (u8.length % 32)) % 32));

// A typed value: { t: 'uint'|'address'|'bytes32'|'bytes'|'array', v }
const isDynamic = (x) => x.t === 'bytes' || x.t === 'array';

function encodeOne(x) {
  switch (x.t) {
    case 'uint': return word(x.v);
    case 'address': { const a = unhex(x.v); if (a.length !== 20) throw new Error('address'); return concat(new Uint8Array(12), a); }
    case 'bytes32': { const b = typeof x.v === 'string' ? unhex(x.v) : x.v; if (b.length !== 32) throw new Error('bytes32'); return b; }
    case 'bytes': { const b = typeof x.v === 'string' ? unhex(x.v) : x.v; return concat(word(b.length), pad32(b)); }
    case 'array': return concat(word(x.v.length), encodeTuple(x.v));
    default: throw new Error('type ' + x.t);
  }
}

/** Standard ABI head/tail encoding of a tuple of typed values. */
export function encodeTuple(items) {
  const heads = [], tails = [];
  let tailOffset = 32 * items.length;
  for (const it of items) {
    if (isDynamic(it)) {
      const enc = encodeOne(it);
      heads.push(word(tailOffset));
      tails.push(enc);
      tailOffset += enc.length;
    } else heads.push(encodeOne(it));
  }
  return concat(...heads, ...tails);
}

/** Wrap nested JS arrays of bigint/number as a typed uint256[]... value. */
export const uintArray = (a) => ({ t: 'array', v: a.map((e) => (Array.isArray(e) ? uintArray(e) : { t: 'uint', v: e })) });

export const callData = (selectorHex, items) => hex(concat(unhex(selectorHex), encodeTuple(items)));

export function decodeWords(retHex) {
  const b = unhex(retHex);
  const out = [];
  for (let i = 0; i + 32 <= b.length; i += 32) {
    let x = 0n;
    for (let j = 0; j < 32; j++) x = (x << 8n) | BigInt(b[i + j]);
    out.push(x);
  }
  return out;
}

/** The on-chain ML-DSA-44 key blob ZKNOX_dilithium reads from SSTORE2: abi.encode(bytes aHat, bytes tr, bytes t1). */
export function mldsaKeyBlob({ aHat, t1Hat, tr }) {
  const aEnc = encodeTuple([uintArray(aHat)]);
  const t1Enc = encodeTuple([uintArray(t1Hat)]);
  return encodeTuple([{ t: 'bytes', v: aEnc }, { t: 'bytes', v: tr }, { t: 'bytes', v: t1Enc }]);
}
