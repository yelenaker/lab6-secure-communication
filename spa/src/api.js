import { config, keycloak } from "./keycloak";
import { addEntry, updateEntry } from "./httpLog";

const MASK = "[приховано]";

function maskHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = k.toLowerCase() === "authorization" ? `Bearer ${MASK}` : v;
  }
  return out;
}

async function bearerFor(auth) {
  if (auth === "none") return null;
  try {
    await keycloak.updateToken(30);
  } catch {
    await keycloak.login({ redirectUri: window.location.href });
    throw new Error("Сесія Keycloak завершилась, потрібен повторний вхід");
  }
  return auth === "id" ? keycloak.idToken : keycloak.token;
}

export async function apiFetch(path, { method = "GET", headers = {}, body, label, auth = "access", message } = {}) {
  const url = `${config.apiUrl}${path}`;
  const reqHeaders = { ...headers };
  const token = await bearerFor(auth);
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  if (body !== undefined) reqHeaders["Content-Type"] = "application/json";

  const id = addEntry({
    label,
    time: new Date().toLocaleTimeString("uk-UA"),
    request: { method, url, headers: maskHeaders(reqHeaders), body },
    response: null,
    message,
  });

  const started = performance.now();
  let res;
  try {
    res = await fetch(url, {
      method,
      headers: reqHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    updateEntry(id, {
      response: { status: 0, statusText: "Network error", durationMs: Math.round(performance.now() - started), headers: {}, body: String(err) },
    });
    throw err;
  }
  const text = await res.text();
  let data = text;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  updateEntry(id, {
    response: {
      status: res.status,
      statusText: res.statusText,
      durationMs: Math.round(performance.now() - started),
      headers: Object.fromEntries(res.headers.entries()),
      body: data,
    },
  });
  return { status: res.status, ok: res.ok, data, entryId: id };
}
