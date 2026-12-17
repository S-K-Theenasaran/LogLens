import { useEffect, useState } from "react";

import {
  Zap,
  CheckCircle,
  AlertTriangle,
  FileText,
  Sparkles,
} from "lucide-react";

import { getHistory } from "../hooks/usePagedHistory";

import "./LiveActivity.css";

function number(value) {
  return value == null
    ? "N/A"
    : Number(value).toLocaleString();
}

function time(value) {
  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "N/A"
    : date.toLocaleTimeString();
}

export default function LiveActivity({
  services = {},
  notificationLevels,
  monitoringSettings = {},
  paused = false,
  onApplications,
}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [summaryStyle, setSummaryStyle] =
    useState("plain");

  const application =
    monitoringSettings.application || "";

  const severityKey =
    notificationLevels == null
      ? null
      : notificationLevels.join(",");

  const localReady =
    services.localAI === "ready";

  const apiReady =
    services.aiAPI === "connected";

  const rabbitReady =
    services.rabbitmq === "connected";

  useEffect(() => {
    if (paused) return;

    const controller = new AbortController();

    let timer;

    setData(null);
    setError("");

    async function refresh() {
      const params = new URLSearchParams();

      if (application) {
        params.set("application", application);
      }

      if (severityKey !== null) {
        params.set("severity", severityKey);
      }

      try {
        const result = await getHistory(
          `dashboard/live-activity?${params}`,
          controller.signal
        );

        if (!controller.signal.aborted) {
          setData(result);
          setError("");
          onApplications?.(
            result.applications ?? []
          );
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message);
        }
      } finally {
        if (!controller.signal.aborted) {
          timer = setTimeout(refresh, 5000);
        }
      }
    }

    refresh();

    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [
    application,
    severityKey,
    paused,
    onApplications,
  ]);

  const statistics = [
    {
      title: "Logs checked (1h)",
      value: number(data?.logsChecked),
      suffix: paused ? "Paused" : "live",
      note: "Logs processed in the last hour",
      icon: Zap,
      color: "#006da8",
    },
    {
      title: "Normal activity",
      value:
        data?.normalPercentage == null
          ? "N/A"
          : `${data.normalPercentage}%`,
      suffix: data?.normalPercentage == null ? "No data" : "Normal",
      note: "Cleared by local analyser",
      icon: CheckCircle,
      color: "#18794e",
    },
    {
      title: "Issues spotted",
      value: number(data?.issuesSpotted),
      suffix:
        `${number(data?.completedInvestigations)} AI summarized`,
      note: "Ready to review in Incidents",
      icon: AlertTriangle,
      color: "#a40018",
    },
    {
      title: "Sample error matches",
      value: number(data?.sampleMatches),
      suffix: "matches",
      note:
        `${number(data?.savedReferences)} team examples saved`,
      icon: FileText,
      color: "#ae5700",
    },
  ];

  const apps = data?.applicationActivity ?? [];

  const activityMonitor = data?.activityAnomalies;

  const activityByApp = new Map(
    (activityMonitor?.results ?? []).map(item => [
      item.application,
      item,
    ])
  );

  const unusualLogs = data?.unusualLogs ?? [];
  const recentLogs = data?.recentLogs ?? [];

  return (
    <div className="dashboard live-activity">

      {paused && (
        <div className="ll-view-notice">
          Live view paused. Error detection,
          investigations and Slack notifications continue.
          Resume to refresh the dashboard.
        </div>
      )}

      {error && (
        <div className="dashboard-card" role="alert">
          Dashboard refresh failed: {error}.
          Retrying automatically.
        </div>
      )}

      <div className="la-analysis-grid">

        <section className="dashboard-card">

          <h3>Local log analyser layer</h3>

          <p>
            Scans incoming messages on your server,
            identifies errors and matches your saved
            sample error examples.
          </p>

          <span className={`la-badge ${
            localReady ? "online" : "critical"
          }`}>
            {localReady
              ? "Running locally"
              : "Local analyser unavailable"}
          </span>

          <div className="la-layer-details">

            <div>
              <small>Connected apps</small>
              <strong>
                {number(data?.activeApplications)}
                {" apps sending recent events"}
              </strong>
            </div>

            <div>
              <small>Local checks</small>
              <strong>
                {activityMonitor?.status === "monitoring"
                ? "Error bursts & sample matches"
                : "Error classification & sample matches"}
              </strong>
            </div>

            <div>
              <small>Privacy filter</small>
              <strong>
                Local redaction enabled
              </strong>
            </div>

            <div>
              <small>Human examples loaded</small>
              <strong>
                {number(data?.savedReferences)}
                {" saved error patterns"}
              </strong>
            </div>

          </div>

        </section>

        <section className="dashboard-card la-ai-card">

          <div className="la-card-heading">
            <h3>AI summary layer</h3>
            <Sparkles size={20} color="#006da8" />
          </div>

          <p>
            When the local analyser spots an issue,
            it calls the AI API to provide an explanation
            and technical steps to fix it.
          </p>

          <div className="la-ai-description">

            <label htmlFor="ll-summary-style">
              Summary style
            </label>

            <select
              id="ll-summary-style"
              value={summaryStyle}
              onChange={(event) =>
                setSummaryStyle(event.target.value)
              }
            >
              <option value="plain">
                Plain English (For everyone)
              </option>

              <option value="technical">
                Technical details
              </option>
            </select>

            <small>
              Changes the recent unusual logs view.
            </small>

          </div>

          <div className="la-api-status">

            <span>AI API status</span>

            <strong className={
              apiReady ? "ll-online" : "ll-offline"
            }>
              {apiReady
                ? "Connected"
                : services.aiAPI === "rate_limited" ? "Rate limited" : "Not connected"}
            </strong>

          </div>

        </section>

      </div>

      <div className="statistics-grid">

        {statistics.map(
          ({ title, value, suffix, note, icon: Icon, color }) => (
            <div
              className="dashboard-card la-stat-card"
              key={title}
            >
              <div className="stat-heading">
                <span>{title}</span>
                <Icon size={18} color={color} />
              </div>

              <div className="ll-live-stat">
                <strong>{value}</strong>
                <small style={{ color }}>{suffix}</small>
              </div>

              <div className="la-stat-description">
                {note}
              </div>
            </div>
          )
        )}

      </div>

      <div className="la-monitoring-grid">

        <section className="la-table-card">

          <div className="la-table-heading">
            <h3>Connected apps</h3>

            <span className="la-live-label">
              {rabbitReady
                ? "RabbitMQ connected"
                : "RabbitMQ disconnected"}
            </span>
          </div>

          <div className="la-table-scroll">

            <table className="la-table">

              <thead>
                <tr>
                  <th>App name</th>
                  <th>Status</th>
                  <th className="la-number">
                    Logs / min
                  </th>
                </tr>
              </thead>

              <tbody>

                {!apps.length && (
                  <tr>
                    <td colSpan={3}>
                      {data
                        ? "No application activity in the last hour."
                        : "Waiting for activity data..."}
                    </td>
                  </tr>
                )}

                {apps.map((app) => (
                  <tr key={app.application}>

                    <td>
                      <strong>
                        {app.application}
                      </strong>
                    </td>

                    <td>
                      <span className={`la-badge ${app.color}`}>
                        {app.status}
                      </span>

                    <ActivityWindowStatus
                      monitor={activityMonitor}
                      result={activityByApp.get(app.application)}
                    />
                    </td>

                    <td className="la-number">
                      {number(app.logsPerMinute)}
                    </td>

                  </tr>
                ))}

              </tbody>

            </table>

          </div>

          <div className="la-table-footer">
            Based on observed application logs,
            not a verified uptime check.
          </div>

        </section>

        <section className="la-table-card">

          <div className="la-table-heading">
            <h3>Recent unusual logs</h3>

            <span className="la-blue-text">
              Flagged for AI summary
            </span>
          </div>

          <div className="la-table-scroll">

            <table className="la-table">

              <thead>
                <tr>
                  <th>App</th>
                  <th>What the analyser noticed</th>
                </tr>
              </thead>

              <tbody>

                {!unusualLogs.length && (
                  <tr>
                    <td colSpan={2}>
                      No recent unusual logs.
                    </td>
                  </tr>
                )}

                {unusualLogs.map((log) => (
                  <tr key={log.incidentId}>

                    <td>
                      <strong>
                        {log.application}
                      </strong>
                    </td>

                    <td>

                      <div className="la-error-title">
                        {log.title}
                      </div>

                      {summaryStyle === "technical" && (
                        <div className="la-log-message">
                          {log.message}
                        </div>
                      )}

                      <div className="la-log-meta">

                        <span className={`la-badge ${
                          String(log.severity || "unknown")
                            .toLowerCase()
                        }`}>
                          {log.severity}
                        </span>

                        {log.matchesSample && (
                          <span className="ll-sample-match">
                            Matches sample
                          </span>
                        )}

                        <small>
                          {time(log.receivedAt)}
                        </small>

                      </div>

                    </td>

                  </tr>
                ))}

              </tbody>

            </table>

          </div>

        </section>

      </div>

      <details className="la-table-card">

        <summary className="la-details-heading">
          Recent application activity
          <span>Latest {recentLogs.length} logs</span>
        </summary>

        <div className="la-table-scroll">

          <table className="la-table">

            <thead>
              <tr>
                <th>Time</th>
                <th>Application</th>
                <th>Message</th>
                <th>Status</th>
              </tr>
            </thead>

            <tbody>

              {recentLogs.map((log) => (
                <tr key={log.id}>

                  <td>
                    {time(log.receivedAt || log.timestamp)}
                  </td>

                  <td>{log.application}</td>

                  <td>{log.message}</td>

                  <td>

                    <span className={`la-badge ${
                      log.isError
                        ? String(log.severity || "unknown")
                            .toLowerCase()
                        : "online"
                    }`}>
                      {log.isError
                        ? log.severity
                        : "Normal"}
                    </span>

                  </td>

                </tr>
              ))}

            </tbody>

          </table>

        </div>

      </details>

    </div>
  );
}




function ActivityWindowStatus({ monitor, result }) {

  if (monitor?.status !== "monitoring") {
    return (
      <div className="la-window-status neutral">
        {monitor?.status === "unavailable"
          ? "Burst monitoring unavailable"
          : "Burst monitoring starting"}
      </div>
    );
  }

  if (!result) {
    return (
      <div className="la-window-status neutral">
        No completed window activity
      </div>
    );
  }

  if (result.classification === "INSUFFICIENT_BASELINE") {
    return (
      <div className="la-window-status neutral">
        Learning baseline ({result.trainingWindows}/
        {result.requiredWindows} windows)
      </div>
    );
  }

  if (result.isAnomaly) {

    const reasons = (result.reasons ?? [])
      .slice(0, 2)
      .map(reason => reason.description)
      .join(". ");

    return (
      <div className="la-window-status unusual">

        <strong>
          {result.classification === "STRONG_ANOMALY_SIGNAL"
            ? "Strong anomaly signal"
            : "Unusual activity"}
        </strong>

        <div>
          {reasons || "Activity differs from the learned baseline."}
        </div>

        <div>
          {result.errors} errors in {result.logsChecked} logs
        </div>

      </div>
    );
  }

  return (
    <div className="la-window-status normal">
      Within learned baseline
    </div>
  );
}
