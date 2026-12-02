const enc = new TextEncoder();
const dec = new TextDecoder();

export function toBase64(bytes) {
  let s = "";
  new Uint8Array(bytes).forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s);
}

export function fromBase64(b64) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export async function importRsaPublicKey(base64Pem) {
  const pem = dec.decode(fromBase64(base64Pem));
  const body = pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  return crypto.subtle.importKey("spki", fromBase64(body), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
}

export async function rsaEncrypt(publicKey, text) {
  const ct = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, enc.encode(text));
  return toBase64(ct);
}

export function generateAesKey() {
  return {
    key: toBase64(crypto.getRandomValues(new Uint8Array(32))),
    iv: toBase64(crypto.getRandomValues(new Uint8Array(16))),
  };
}

async function aesCryptoKey(aes, usage) {
  return crypto.subtle.importKey("raw", fromBase64(aes.key), { name: "AES-CBC" }, false, [usage]);
}

export async function aesEncrypt(aes, text) {
  const key = await aesCryptoKey(aes, "encrypt");
  const ct = await crypto.subtle.encrypt({ name: "AES-CBC", iv: fromBase64(aes.iv) }, key, enc.encode(text));
  return toBase64(ct);
}

export async function aesDecrypt(aes, b64) {
  const key = await aesCryptoKey(aes, "decrypt");
  const pt = await crypto.subtle.decrypt({ name: "AES-CBC", iv: fromBase64(aes.iv) }, key, fromBase64(b64));
  return dec.decode(pt);
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
