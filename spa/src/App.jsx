import { useEffect, useState } from "react";
import { Link, Navigate, Route, Routes } from "react-router-dom";
import { config, displayName, keycloak } from "./keycloak";
import { createSession, currentSessionId, listSessions, sendSecureMessage } from "./secureChannel";
import HttpPanel from "./HttpPanel";

const appUrl = () => `${window.location.origin}/app`;
const homeUrl = () => `${window.location.origin}/`;

function Header() {
  return (
    <header className="topbar">
      <Link to="/" className="brand">
        Lab 8 · OIDC Secure Chat
      </Link>
      {keycloak.authenticated ? (
        <div className="user">
          <span>
            Користувач: <b data-testid="username">{displayName()}</b>
          </span>
          <button className="ghost" onClick={() => keycloak.logout({ redirectUri: homeUrl() })}>
            Вийти
          </button>
        </div>
      ) : (
        <span className="muted">Гість</span>
      )}
    </header>
  );
}

function PublicPage() {
  return (
    <main className="public">
      <section className="hero">
        <h1>Захищений обмін повідомленнями</h1>
        <p>
          Вхід виконується через Keycloak (realm <code>{config.realm}</code>) за протоколом OpenID Connect —
          Authorization Code Flow із PKCE (S256). Повідомлення шифруються RSA-OAEP + AES-256-CBC і
          перевіряються SHA-256.
        </p>
        {keycloak.authenticated ? (
          <div className="actions">
            <Link className="primary" to="/app">
              Перейти до повідомлень
            </Link>
          </div>
        ) : (
          <div className="actions">
            <button className="primary" onClick={() => keycloak.register({ redirectUri: appUrl() })}>
              Зареєструватися
            </button>
            <button className="secondary" onClick={() => keycloak.login({ redirectUri: appUrl() })}>
              Увійти
            </button>
          </div>
        )}
      </section>
    </main>
  );
}

function RequireAuth({ children }) {
  useEffect(() => {
    if (!keycloak.authenticated) keycloak.login({ redirectUri: window.location.href });
  }, []);
  if (!keycloak.authenticated) return <main className="public">Перенаправлення на сторінку входу Keycloak…</main>;
  return children;
}

function TokenInfo() {
  const a = keycloak.tokenParsed ?? {};
  const i = keycloak.idTokenParsed ?? {};
  const fmt = (v) => (Array.isArray(v) ? v.join(", ") : String(v ?? "—"));
  const rows = [
    ["iss", a.iss, i.iss],
    ["aud", fmt(a.aud), fmt(i.aud)],
    ["azp", a.azp, i.azp],
    ["typ", a.typ, i.typ],
    ["exp", a.exp && new Date(a.exp * 1000).toLocaleTimeString("uk-UA"), i.exp && new Date(i.exp * 1000).toLocaleTimeString("uk-UA")],
  ];
  return (
    <details className="card" data-testid="token-info">
      <summary>Claims токенів (значення токенів приховано)</summary>
      <table className="claims">
        <thead>
          <tr>
            <th>Claim</th>
            <th>Access token</th>
            <th>ID token</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([k, x, y]) => (
            <tr key={k}>
              <td>{k}</td>
              <td>{x}</td>
              <td>{y}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

function ChatPage() {
  const [text, setText] = useState("Тестове повідомлення Lab 8");
  const [busy, setBusy] = useState(false);
  const [messages, setMessages] = useState([]);
  const [sessions, setSessions] = useState(null);
  const [error, setError] = useState("");
  const [check, setCheck] = useState("");

  async function run(fn) {
    setBusy(true);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  const send = (e) => {
    e.preventDefault();
    if (!text.trim()) return;
    run(async () => {
      const r = await sendSecureMessage(text.trim());
      setMessages((m) => [...m, { text: text.trim(), ...r }]);
    });
  };

  const loadSessions = () =>
    run(async () => {
      const r = await listSessions("access");
      if (!r.ok) throw new Error(`GET /api/sessions: HTTP ${r.status}`);
      setSessions(r.data);
    });

  const probe = (auth) =>
    run(async () => {
      const r = await listSessions(auth);
      setCheck(`GET /api/sessions ${auth === "id" ? "з ID token" : "без токена"} → HTTP ${r.status}`);
    });

  return (
    <main className="layout">
      <section className="left">
        <div className="card">
          <h2>Вітаємо, {displayName()}!</h2>
          <p className="muted">
            Поточна криптографічна сесія: <code data-testid="session-id">{currentSessionId() ?? "ще не створена"}</code>
          </p>
          <form onSubmit={send} className="send">
            <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Введіть повідомлення" data-testid="message-input" />
            <button className="primary" disabled={busy} data-testid="send">
              Надіслати
            </button>
          </form>
          <div className="row">
            <button className="secondary" disabled={busy} onClick={() => run(createSession)}>
              Нова криптографічна сесія
            </button>
            <button className="secondary" disabled={busy} onClick={loadSessions} data-testid="load-sessions">
              Переглянути сесії
            </button>
          </div>
          {error && <p className="error">{error}</p>}
        </div>

        <div className="card">
          <h3>Розшифровані відповіді сервера</h3>
          {messages.length === 0 && <p className="muted">Повідомлень ще немає.</p>}
          {messages.map((m, idx) => (
            <div className="msg" key={idx} data-testid="reply">
              <div>
                <span className="tag">Ви</span> {m.text}
              </div>
              <div>
                <span className="tag ok">Сервер</span> {m.decrypted}
              </div>
              <div className="muted small">
                session_id: {m.sessionId}
                {m.renewed && <span className="warn"> · сесію оновлено після 440</span>}
              </div>
            </div>
          ))}
        </div>

        {sessions && (
          <div className="card" data-testid="sessions">
            <h3>Криптографічні сесії (GET /api/sessions)</h3>
            <table className="claims">
              <thead>
                <tr>
                  <th>session_id</th>
                  <th>Статус</th>
                  <th>expired_at (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.session_id}>
                    <td>
                      <code>{s.session_id}</code>
                    </td>
                    <td className={s.is_valid ? "okc" : "errc"}>{s.is_valid ? "активна" : "прострочена"}</td>
                    <td>{s.expired_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="card">
          <h3>Перевірка захисту API</h3>
          <div className="row">
            <button className="ghost" disabled={busy} onClick={() => probe("none")} data-testid="probe-none">
              GET /api/sessions без токена
            </button>
            <button className="ghost" disabled={busy} onClick={() => probe("id")} data-testid="probe-id">
              GET /api/sessions з ID token
            </button>
          </div>
          {check && <p data-testid="probe-result">{check}</p>}
        </div>

        <TokenInfo />
      </section>
      <HttpPanel />
    </main>
  );
}

export default function App() {
  return (
    <>
      <Header />
      <Routes>
        <Route path="/" element={<PublicPage />} />
        <Route
          path="/app"
          element={
            <RequireAuth>
              <ChatPage />
            </RequireAuth>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  );
}
