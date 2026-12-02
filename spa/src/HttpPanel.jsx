import { clearEntries, useHttpLog } from "./httpLog";

const pretty = (v) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));

function KV({ obj }) {
  const entries = Object.entries(obj ?? {});
  if (entries.length === 0) return <div className="muted small">—</div>;
  return (
    <table className="kv">
      <tbody>
        {entries.map(([k, v]) => (
          <tr key={k}>
            <td>{k}</td>
            <td>{String(v)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function statusClass(status) {
  if (!status) return "pending";
  if (status < 300) return "s2";
  if (status === 440) return "s440";
  return "s4";
}

export default function HttpPanel() {
  const log = useHttpLog();
  return (
    <aside className="panel" data-testid="http-panel">
      <div className="panel-head">
        <h2>HTTP-обмін із сервером</h2>
        <button className="ghost small" onClick={clearEntries}>
          Очистити
        </button>
      </div>
      {log.length === 0 && <p className="muted">Запитів до API ще не було.</p>}
      <ol className="entries">
        {log.map((e) => (
          <li key={e.id} className={`entry ${statusClass(e.response?.status)}`} data-testid="http-entry">
            <details open={e.id === log[log.length - 1].id}>
              <summary>
                <span className="num">#{e.id}</span>
                <span className="method">{e.request.method}</span>
                <span className="path">{new URL(e.request.url).pathname}</span>
                <span className={`status ${statusClass(e.response?.status)}`}>{e.response ? e.response.status : "…"}</span>
                <span className="muted small">{e.response ? `${e.response.durationMs} мс` : ""}</span>
                <div className="label">
                  {e.label} · {e.time}
                </div>
              </summary>
              <div className="detail">
                <h4>Запит</h4>
                <div className="mono small">
                  {e.request.method} {e.request.url}
                </div>
                <KV obj={e.request.headers} />
                {e.request.body !== undefined && <pre>{pretty(e.request.body)}</pre>}
                <h4>Відповідь</h4>
                {e.response && (
                  <>
                    <div className="mono small">
                      HTTP {e.response.status} {e.response.statusText} · {e.response.durationMs} мс
                    </div>
                    <KV obj={e.response.headers} />
                    {e.response.body !== null && e.response.body !== "" && <pre>{pretty(e.response.body)}</pre>}
                  </>
                )}
                {e.message && (
                  <>
                    <h4>Повідомлення</h4>
                    <table className="kv">
                      <tbody>
                        {e.message.note && (
                          <tr>
                            <td>Дані сесії</td>
                            <td>{e.message.note}</td>
                          </tr>
                        )}
                        {e.message.plaintext && (
                          <tr>
                            <td>Початковий текст</td>
                            <td>{e.message.plaintext}</td>
                          </tr>
                        )}
                        {e.message.hash && (
                          <tr>
                            <td>SHA-256 (x-hash)</td>
                            <td className="mono">{e.message.hash}</td>
                          </tr>
                        )}
                        {e.message.encrypted && (
                          <tr>
                            <td>Зашифровано (AES)</td>
                            <td className="mono">{e.message.encrypted}</td>
                          </tr>
                        )}
                        {e.message.encryptedResponse && (
                          <tr>
                            <td>Зашифрована відповідь</td>
                            <td className="mono">{e.message.encryptedResponse}</td>
                          </tr>
                        )}
                        {e.message.decrypted && (
                          <tr>
                            <td>Розшифрована відповідь</td>
                            <td>{e.message.decrypted}</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </>
                )}
              </div>
            </details>
          </li>
        ))}
      </ol>
    </aside>
  );
}
