import { useEffect, useState } from "react";
import { Copy, Plus, RefreshCw } from "lucide-react";

import "./ConnectApplication.css";


async function request(path = "", method = "GET", body, signal) {

  const response = await fetch(`/api/applications${path}`, {
    method,
    credentials: "include",
    cache: "no-store",
    signal,
    headers: method === "GET" ? {} : {
      "Content-Type": "application/json",
      "X-LogLens-Management": "1"
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : `Request failed (${response.status})`
    );

    error.status = response.status;
    throw error;
  }

  return data;
}


export default function ConnectApplication() {

  const [applications, setApplications] = useState([]);
  const [name, setName] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const [issued, setIssued] = useState(null);
  const [keyCopyStatus, setKeyCopyStatus] = useState("idle");

  function updateIssued(value) {
    setIssued(value);
    setKeyCopyStatus("idle");
  }
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [accessDenied, setAccessDenied] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {

    const controller = new AbortController();

    request("", "GET", undefined, controller.signal)
      .then(data => setApplications(data.items || []))
      .catch(err => {
        if (controller.signal.aborted) return;
        setAccessDenied([401, 403].includes(err.status));
        setError(err.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();

  }, []);


  const selected =
    applications.find(app => app.id === selectedId)
    || applications[0];

  const endpoint = `${window.location.origin}/api/logs/ingest`;

  const snippet = selected ? [
    'import os',
    'import requests',
    '',
    'response = requests.post(',
    `    ${JSON.stringify(endpoint)},`,
    '    headers={',
    '        "X-API-Key": os.environ["LOGLENS_APPLICATION_API_KEY"]',
    '    },',
    '    json={',
    `        "application": ${JSON.stringify(selected.name)},`,
    '        "level": "INFO",',
    '        "message": "Application connected to LogLens"',
    '    },',
    '    timeout=10',
    ')',
    '',
    'response.raise_for_status()'
  ].join("\n") : "";


  function updateApplication(application) {

    setApplications(previous => [
      application,
      ...previous.filter(item => item.id !== application.id)
    ].sort((a, b) => b.id - a.id));

    setSelectedId(application.id);
  }


  async function refresh() {

    setLoading(true);
    setError("");

    try {
      const data = await request();
      setApplications(data.items || []);
      setAccessDenied(false);
    } catch (err) {
      setAccessDenied([401, 403].includes(err.status));
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }


  async function register(event) {

    event.preventDefault();

    if (!name.trim() || busy) return;

    setBusy(true);
    setError("");
    setNotice("");

    try {
      const data = await request("", "POST", {
        name: name.trim()
      });

      updateApplication(data.application);

      updateIssued({
        name: data.application.name,
        id: data.application.id,
        key: data.apiKey
      });

      setShowKey(false);
      setName("");
      setNotice("Application registered successfully.");

    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }


  async function rotate(application) {

    if (!window.confirm(
      `Generate a new key for ${application.name}? Any previous key will stop working.`
    )) return;

    setBusy(true);
    setError("");
    setNotice("");

    try {
      const data = await request(
        `/${application.id}/rotate`,
        "POST"
      );

      updateApplication(data.application);

      updateIssued({
        name: application.name,
        id: application.id,
        key: data.apiKey
      });

      setShowKey(false);
      setNotice("New key generated.");

    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }


  async function revoke(application) {

    if (!window.confirm(
      `Revoke access for ${application.name}?`
    )) return;

    setBusy(true);
    setError("");
    setNotice("");

    try {
      const data = await request(
        `/${application.id}/revoke`,
        "POST"
      );

      updateApplication(data);

      if (issued?.id === application.id) updateIssued(null);

      setNotice("Application key revoked.");

    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }


  async function copy(value, isKey = false) {

    if (isKey) {
      setKeyCopyStatus("copying");
    }

    try {

      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard unavailable");
      }

      await navigator.clipboard.writeText(value);

      if (isKey) {
        setKeyCopyStatus("copied");
      } else {
        setNotice("Copied to clipboard.");
      }

    } catch {

      if (isKey) {
        setKeyCopyStatus("failed");
      } else {
        setError("Clipboard unavailable. Copy the value manually.");
      }

    }
  }


  if (accessDenied) {
    return (
      <section className="ca-card">
        Application management access is required.
        Contact your LogLens administrator.
      </section>
    );
  }


  return (
    <div className="ca-page">

      {error && <div className="ca-error" role="alert">{error}</div>}

      {notice && <div className="ca-notice" role="status">{notice}</div>}

      <section className="ca-card">

        <h2>Register an application</h2>

        <form onSubmit={register} className="ca-form">

          <label htmlFor="ca-name">Application name</label>

          <div className="ca-form-row">

            <input
              id="ca-name"
              value={name}
              maxLength={150}
              placeholder="e.g. Payment Service"
              required
              onChange={event => setName(event.target.value)}
            />

            <button disabled={busy || loading} className="ca-primary">
              <Plus size={16} /> Register application
            </button>

          </div>

        </form>

      </section>


      {issued && (
        <section className="ca-card ca-key-card">

          <h2>New API key - {issued.name}</h2>

          <p>
            Save this key securely before leaving this page.
            It cannot be retrieved again.
          </p>

          <div className="ca-form-row">

            <input
              type={showKey ? "text" : "password"}
              value={issued.key}
              readOnly
              autoComplete="off"
              aria-label="Generated application API key"
            />

            <button onClick={() => setShowKey(!showKey)}>
              {showKey ? "Hide" : "Show"}
            </button>

            <button
              type="button"
              className="ca-key-copy-button"
              disabled={keyCopyStatus === "copying"}
              onClick={() => copy(issued.key, true)}
            >
              <Copy size={15} />
              {keyCopyStatus === "copying"
                ? "Copying..."
                : keyCopyStatus === "copied"
                  ? "Copy again"
                  : "Copy key"}
            </button>

          </div>

          {keyCopyStatus === "copied" && (
            <p className="ca-key-copy-success" role="status">
              API key copied successfully. You can copy it again.
            </p>
          )}

          {keyCopyStatus === "failed" && (
            <p className="ca-key-copy-error" role="alert">
              Unable to copy automatically. Click Show and copy the key manually.
            </p>
          )}

          <button
            type="button"
            className="ca-link"
            onClick={() => updateIssued(null)}
          >
            Dismiss saved key
          </button>

        </section>
      )}


      <section className="ca-card">

        <div className="ca-heading">
          <h2>Registered applications</h2>

          <button onClick={refresh} disabled={loading || busy}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>

        <div className="ca-table-scroll">

          <table className="ca-table">

            <thead>
              <tr>
                <th>Application</th>
                <th>API key</th>
                <th>Status</th>
                <th>Last log accepted</th>
                <th>Actions</th>
              </tr>
            </thead>

            <tbody>

              {!applications.length && (
                <tr>
                  <td colSpan={5}>
                    {loading
                      ? "Loading applications..."
                      : "No registered applications."}
                  </td>
                </tr>
              )}

              {applications.map(app => (
                <tr key={app.id}>

                  <td data-label="Application"><strong>{app.name}</strong></td>

                  <td data-label="API key">
                    <code>
                      {app.keyPrefix ? `${app.keyPrefix}...` : "-"}
                    </code>
                  </td>

                  <td data-label="Status">
                    <span className={`ca-badge ${
                      app.keyActive ? "active" : "revoked"
                    }`}>
                      {app.keyActive ? "Key active" : "Revoked"}
                    </span>
                  </td>

                  <td data-label="Last log accepted">
                    {app.lastAcceptedAt
                      ? new Date(app.lastAcceptedAt).toLocaleString()
                      : "No logs submitted"}
                  </td>

                  <td data-label="Actions">
                    <div className="ca-actions">

                      <button onClick={() => setSelectedId(app.id)}>
                        Setup
                      </button>

                      <button
                        disabled={busy || loading}
                        onClick={() => rotate(app)}
                      >
                        {app.keyActive ? "Rotate key" : "Issue new key"}
                      </button>

                      <button
                        className="ca-danger"
                        disabled={busy || loading || !app.keyActive}
                        onClick={() => revoke(app)}
                      >
                        Revoke
                      </button>

                    </div>
                  </td>

                </tr>
              ))}

            </tbody>
          </table>

        </div>

      </section>


      {selected && (
        <section className="ca-card">

          <h2>Integration setup - {selected.name}</h2>

          {!selected.keyActive && (
            <p className="ca-error">
              Issue a new key before sending logs.
            </p>
          )}

          <ol>
            <li>Store the application key in your backend's environment variables.</li>
            <li>Send logs to the endpoint below.</li>
            <li>Open Live Activity or RabbitMQ Streams to verify incoming logs.</li>
          </ol>

          <label>Ingestion endpoint</label>

          <div className="ca-form-row">
            <input value={endpoint} readOnly aria-label="Ingestion endpoint" />
            <button onClick={() => copy(endpoint)}>
              <Copy size={15} /> Copy
            </button>
          </div>

          {["localhost", "127.0.0.1"].includes(window.location.hostname) && (
            <p className="ca-muted">
              This local address is accessible only on the LogLens host.
              Remote applications require a reachable deployment URL.
            </p>
          )}

          <div className="ca-heading">
            <h3>Python integration example</h3>
            <button onClick={() => copy(snippet)}>
              <Copy size={15} /> Copy code
            </button>
          </div>

          <p className="ca-muted">
            Install requests and configure LOGLENS_APPLICATION_API_KEY
            in your backend environment before running this example.
          </p>

          <pre className="ca-code">{snippet}</pre>

          <p className="ca-muted">
            HTTP 202 means the log was accepted for processing.
            Use /api/logs/batch to submit up to 50 logs.
          </p>

        </section>
      )}

    </div>
  );
}
