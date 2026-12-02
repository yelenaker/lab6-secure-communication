import { apiFetch } from "./api";
import { aesDecrypt, aesEncrypt, generateAesKey, importRsaPublicKey, rsaEncrypt, sha256Hex } from "./crypto";
import { updateEntry } from "./httpLog";

let session = null;

function fail(res, what) {
  const detail = res.data && typeof res.data === "object" ? res.data.detail : res.data;
  return new Error(`${what}: HTTP ${res.status}${detail ? ` – ${detail}` : ""}`);
}

export function currentSessionId() {
  return session?.sessionId ?? null;
}

export async function createSession() {
  const gen = await apiFetch("/api/crypto-keys/generate/rsa-keys", { method: "POST", label: "Генерація RSA-ключів" });
  if (!gen.ok) throw fail(gen, "Генерація RSA-ключів");
  const keyId = gen.data.id;

  const pub = await apiFetch(`/api/crypto-keys/rsa-public-key/${keyId}`, { label: "Отримання публічного ключа" });
  if (!pub.ok) throw fail(pub, "Отримання публічного ключа");
  const publicKey = await importRsaPublicKey(pub.data.public_key);

  const aes = generateAesKey();
  const sessionId = crypto.randomUUID();
  const encryptedPayload = await rsaEncrypt(publicKey, JSON.stringify({ session_id: sessionId, aes_key: aes.key, aes_iv: aes.iv }));

  const res = await apiFetch("/api/secure/session", {
    method: "POST",
    headers: { "x-rsa-id": String(keyId) },
    body: { encrypted_payload: encryptedPayload },
    label: "Створення криптографічної сесії",
    message: { note: "RSA-OAEP(SHA-256) шифрує {session_id, aes_key: [приховано], aes_iv: [приховано]}" },
  });
  if (!res.ok) throw fail(res, "Створення сесії");
  session = { sessionId, aes };
  return session;
}

async function postMessage(text, label) {
  const encrypted = await aesEncrypt(session.aes, text);
  const hash = await sha256Hex(text);
  const res = await apiFetch("/api/secure/message", {
    method: "POST",
    headers: { "x-session-id": session.sessionId, "x-hash": hash },
    body: { encrypted_message: encrypted },
    label,
    message: { plaintext: text, encrypted, hash, sessionId: session.sessionId },
  });
  return { ...res, encrypted, hash };
}

export async function sendSecureMessage(text) {
  if (!session) await createSession();
  let res = await postMessage(text, "Надсилання повідомлення");
  let renewed = false;
  if (res.status === 440) {
    renewed = true;
    await createSession();
    res = await postMessage(text, "Повторне надсилання після 440");
  }
  if (!res.ok) throw fail(res, "Надсилання повідомлення");
  const decrypted = await aesDecrypt(session.aes, res.data.encrypted_response);
  updateEntry(res.entryId, {
    message: {
      plaintext: text,
      encrypted: res.encrypted,
      hash: res.hash,
      sessionId: session.sessionId,
      encryptedResponse: res.data.encrypted_response,
      decrypted,
    },
  });
  return { decrypted, sessionId: session.sessionId, renewed };
}

export async function listSessions(auth = "access") {
  const res = await apiFetch("/api/sessions", {
    label: auth === "access" ? "Список криптографічних сесій" : auth === "id" ? "Перевірка: GET /api/sessions з ID token" : "Перевірка: GET /api/sessions без токена",
    auth,
  });
  return res;
}
