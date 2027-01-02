"use strict";

// The desktop proxy frames each box as base64(nonce || box).
function rustPassChannel(nacl, exchange) {
  function encode(bytes) {
    let binary = "";
    for (let i=0; i<bytes.length; i+=8192)
      binary += String.fromCharCode(...bytes.subarray(i,i+8192));
    return btoa(binary);
  }
  function check(condition) {
    if (!condition) throw new Error("Invalid RustPass response");
  }
  function decode(s, max = 8192) {
    check(typeof s === "string" && s.length <= max);
    const bytes = Uint8Array.from(atob(s), c => c.charCodeAt(0));
    check(encode(bytes) === s);
    return bytes;
  }
  function incrementNonce(nonce) {
    for (let i = 0; i < nonce.length; i++) if (++nonce[i] & 255) break;
  }
  const pair = nacl.box.keyPair();
  let shared;
  let closed = false;
  async function start() {
    check(!closed && !shared);
    const action = "change-public-keys";
    const nonce = nacl.randomBytes(24);
    try {
      const r = await exchange({action, nonce: encode(nonce), publicKey: encode(pair.publicKey)});
      incrementNonce(nonce);
      check(!closed && r.action === action && r.nonce === encode(nonce) && r.success === "true" && !r.error);
      const pk = decode(r.publicKey);
      check(pk.length === 32);
      const raw = nacl.scalarMult(pair.secretKey, pk);
      const valid = raw.some(byte => byte !== 0);
      raw.fill(0);
      check(valid);
      shared = nacl.box.before(pk, pair.secretKey);
    } finally {
      pair.secretKey.fill(0);
    }
  }
  async function call(action, args = {}) {
    check(!closed && shared && ["get-databasehash","test-associate","associate","get-database-entries","get-logins"].includes(action));
    const nonce = nacl.randomBytes(24);
    const text = new TextEncoder().encode(JSON.stringify({...args, action}));
    const cipher = nacl.box.after(text, nonce, shared);
    text.fill(0);
    const message = encode(new Uint8Array([...nonce, ...cipher]));
    const r = await exchange({action, nonce: encode(nonce), message});
    // RustPass increments the 24-byte nonce little-endian on reply.
    incrementNonce(nonce);
    check(!closed && r.action === action && r.nonce === encode(nonce) && !r.error);
    const listing = action === "get-database-entries" ||
      (action === "get-logins" && typeof args.url === "string" && args.url === args.submitUrl);
    const limit = 480 * 1024 + 40; // plaintext + nonce + authentication tag
    const frame = decode(r.message, listing ? 4 * Math.ceil(limit / 3) : 8192);
    check(frame.length <= limit);
    check(frame.length >= 40 && nacl.verify(frame.subarray(0,24), nonce));
    const plain = nacl.box.open.after(frame.subarray(24), nonce, shared);
    check(plain);
    try {
      const result = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(plain));
      check(result.nonce === r.nonce && (!result.action || result.action === action));
      return result;
    } finally {
      plain.fill(0);
    }
  }
  function close() {
    closed = true;
    pair.secretKey.fill(0);
    shared?.fill(0);
  }
  return {start, call, close};
}
if (typeof module !== "undefined") module.exports = rustPassChannel;
