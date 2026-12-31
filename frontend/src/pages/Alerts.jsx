import { useEffect, useState } from "react";
import {
  AlertTriangle,
  TrendingUp,
  SlidersHorizontal,
  Layers,
  Sparkles,
  Search,
  Download,
  ArrowRight,
} from "lucide-react";

import { getHistory } from "../hooks/usePagedHistory";
import "./Alerts.css";

const defaults = {
  application: "",
  sensitivity: "balanced",
  interval: 5,
};

const labels = {
  sensitive: "Sensitive",
  balanced: "Balanced",
  conservative: "Conservative",
};

function time(value) {
  return new Date(value).toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit",
  });
}

function periodTime(period) {
  return `${time(period.start)} – ${time(period.end)}`;
}

function number(value) {
  return value == null ? "—" : value.toLocaleString();
}

function Badge({ severity }) {
  return (
    <span className={`ap-severity ${String(severity || "none").toLowerCase()}`}>
      {severity}
    </span>
  );
}

export default function Alerts({
  monitoringSettings = defaults,
  notificationLevels,
  notifications = [],
  onViewIncident,
  onMarkAsRead,
  onOpenIncidents,
  onApplications,
  onReportReady,
  showDownloadButton = true,
}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [flaggedPage, setFlaggedPage] = useState(1);
  const [selected, setSelected] = useState(null);
  const [opening, setOpening] = useState(false);

  const { application, sensitivity, interval } =
    monitoringSettings;

  const severityKey =
    notificationLevels == null
      ? null
      : notificationLevels.join(",");

  useEffect(() => {
    const controller = new AbortController();
    let timer;

    setData(null);
    setSelected(null);

    async function load() {
      const params = new URLSearchParams({
        interval: String(interval),
        sensitivity,
      });

      if (application) params.set("application", application);
      if (severityKey !== null) params.set("severity", severityKey);

      try {
        const result = await getHistory(
          `dashboard/alert-activity?${params}`,
          controller.signal
        );

        if (!controller.signal.aborted) {
          setData(result);
          setError("");
          onApplications?.(result.applications ?? []);
        }
      } catch (err) {
        if (!controller.signal.aborted) setError(err.message);
      } finally {
        if (!controller.signal.aborted) {
          timer = setTimeout(load, 5000);
        }
      }
    }

    load();

    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [application, sensitivity, interval, severityKey, onApplications]);

  const ready = Boolean(data);

  useEffect(() => {
    onReportReady?.(ready);
    return () => onReportReady?.(false);
  }, [ready, onReportReady]);

  const periods = data?.periods ?? [];

  const flagged = periods
    .filter(period => period.flagged)
    .slice()
    .reverse();

  const matching = flagged.filter(period =>
    [
      period.severity,
      ...period.issues.flatMap(issue => [
        issue.title,
        issue.application,
      ]),
    ].join(" ").toLowerCase().includes(search.toLowerCase().trim())
  );

  const current =
    periods.find(period => period.start === selected) ??
    flagged[0] ??
    [...periods].reverse().find(period => period.logsChecked > 0);

  const latest = data?.latestIncident;

  const stats = [
    {
      title: "Unusual periods",
      value: number(data?.unusualPeriods),
      note: "Spotted in the last four hours",
      icon: AlertTriangle,
    },
    {
      title: "Most affected app",
      value: data?.mostAffectedApp?.application ?? "None",
      note: `${data?.mostAffectedApp?.errors ?? 0} detected errors`,
      icon: TrendingUp,
    },
    {
      title: "Sensitivity",
      value: labels[sensitivity],
      note: "Dashboard alert threshold",
      icon: SlidersHorizontal,
    },
    {
      title: "AI summaries ready",
      value: number(data?.aiSummariesReady),
      note: "Plain-English guidance",
      icon: Layers,
    },
  ];

  const points = periods.map((period, index) => ({
    ...period,
    x: 65 + index * 910 / Math.max(periods.length - 1, 1),
    y: period.issueLevel == null
      ? null
      : 220 - period.issueLevel * 1.9,
  }));

  const segments = [];
  let group = [];

  for (const point of points) {
    if (point.y == null) {
      if (group.length) segments.push(group);
      group = [];
    } else {
      group.push(point);
    }
  }

  if (group.length) segments.push(group);

  const thresholdY =
    220 - (data?.alertThreshold ?? 50) * 1.9;

  async function viewPeriod(period) {
    if (!period.representativeIncidentId) return;

    setOpening(true);

    try {
      const incident = await getHistory(
        `incidents/${encodeURIComponent(period.representativeIncidentId)}`
      );

      onViewIncident?.(incident);
    } catch (err) {
      setError(err.message);
    } finally {
      setOpening(false);
    }
  }

  function downloadReport(event) {
    event.preventDefault();

    if (!data) return;

    const blob = new Blob(
      [JSON.stringify(data, null, 2)],
      { type: "application/json" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "loglens-alert-report.json";

    link.click();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }


  const flaggedPageSize = 10;

  const flaggedTotalPages = Math.max(
    1,
    Math.ceil(matching.length / flaggedPageSize)
  );

  const currentFlaggedPage = Math.min(
    flaggedPage,
    flaggedTotalPages
  );

  const flaggedStart =
    (currentFlaggedPage - 1) * flaggedPageSize;

  const visiblePeriods = matching.slice(
    flaggedStart,
    flaggedStart + flaggedPageSize
  );

  return (
    <div className="alerts-page">

      <form id="alerts-download-form" onSubmit={downloadReport}>
        {showDownloadButton && (
          <div className="ap-toolbar">
            <button type="submit" className="ap-download" disabled={!data}>
              <Download size={16} /> Download report
            </button>
          </div>
        )}
      </form>

      {error && <p className="ap-error" role="alert">{error}</p>}

      <div className="ap-statistics-grid">
        {stats.map(({ title, value, note, icon: Icon }) => (
          <div className="ap-stat-card" key={title}>
            <div className="ap-stat-heading">
              {title}
              <Icon size={18} color="#006da8" />
            </div>

            <div className="ap-stat-main">
              <strong>{value}</strong>

              {title === "AI summaries ready" && onOpenIncidents && (
                <button className="ap-link" onClick={onOpenIncidents}>
                  Open Incidents <ArrowRight size={13} />
                </button>
              )}
            </div>

            <div className="ap-stat-note">{note}</div>
          </div>
        ))}
      </div>

      <section className="ap-card">
        <div className="ap-card-header">
          <div className="ap-summary-heading">
            <Sparkles size={20} color="#a40018" />
            <h2>AI Incident Summary</h2>
            {latest && <Badge severity={latest.severity} />}
          </div>

          {latest && (
            <div className="ap-actions">
              <button
                className="ap-outline-button"
                disabled={!notifications.includes(latest.id)}
                onClick={() => onMarkAsRead?.(latest.id)}
              >
                {notifications.includes(latest.id) ? "Mark as seen" : "Seen"}
              </button>

              <button
                className="ap-blue-button"
                onClick={() => onViewIncident?.(latest)}
              >
                View full incident →
              </button>
            </div>
          )}
        </div>

        {latest ? (
          <div className="ap-summary-grid">
            <div>
              <h3>What happened</h3>
              <strong>{latest.title}</strong>
              <p>{latest.report?.explanation || latest.log?.message}</p>
              {latest.report?.impact && <p>{latest.report.impact}</p>}
            </div>

            <div>
              <h3>What you can do to fix it</h3>

              {latest.report?.recommendations?.length ? (
                <ul className="ap-recommendations">
                  {latest.report.recommendations.slice(0, 3).map((item, index) => (
                    <li key={index}>{item}</li>
                  ))}
                </ul>
              ) : (
                <p>
                  {latest.status === "failed"
                    ? "AI investigation unavailable."
                    : latest.status === "completed"
                      ? "No additional recommendations."
                      : "AI investigation in progress."}
                </p>
              )}
            </div>
          </div>
        ) : (
          <div className="ap-summary-grid">
            <p>{data ? "No incidents detected." : "Loading incidents..."}</p>
          </div>
        )}
      </section>

      <section className="ap-card ap-graph-card">
        <div className="ap-graph-header">
          <div>
            <h2>Error activity over time</h2>
            <p className="ap-caption">
              Last 4 hours · Hover or click a point to inspect its activity.
            </p>
          </div>

          <div className="ap-chart-legend">
            <span><i className="ap-legend-line" /> Issue level</span>
            <span><i className="ap-legend-threshold" /> Alert line</span>
            <span><i className="ap-legend-dot" /> Alert</span>
          </div>
        </div>

        <div className="ap-selected-period">
          {current ? (
            <>
              <strong>{periodTime(current)}</strong>
              <Badge severity={current.severity} />
              <span>{number(current.logsChecked)} logs checked</span>
              <span>{current.issues.map(issue => issue.title).join(" · ")}</span>
            </>
          ) : (
            <span>No captured activity in the selected window.</span>
          )}
        </div>

        <div className="ap-chart-scroll">
          <svg viewBox="0 0 1000 280" className="ap-line-chart" aria-label="Error severity over time">

            {[[100,"Critical"],[75,"High"],[50,"Medium"],[25,"Low"],[0,"None"]].map(([value,label]) => (
              <g key={value}>
                <line x1="65" x2="975" y1={220-value*1.9} y2={220-value*1.9} stroke="#dedede" />
                <text x="54" y={224-value*1.9} textAnchor="end" className="ap-axis-label">
                  {label}
                </text>
              </g>
            ))}

            {segments.map((items, index) => {
              const line = items.map(point => `${point.x},${point.y}`).join(" ");

              return (
                <g key={index}>
                  <polygon
                    points={`${items[0].x},220 ${line} ${items[items.length-1].x},220`}
                    fill="#eaf3fd"
                  />
                  <polyline points={line} fill="none" stroke="#006da8" strokeWidth="2.4" />
                </g>
              );
            })}

            <line
              x1="65" x2="975"
              y1={thresholdY} y2={thresholdY}
              stroke="#a40018" strokeDasharray="6 5"
            />

            <text x="968" y={thresholdY-7} textAnchor="end" className="ap-threshold-label">
              Alert line
            </text>

            {points.filter(point => point.y != null).map(point => (
              <circle
                key={point.start}
                cx={point.x}
                cy={point.y}
                r={current?.start === point.start ? 6 : 4}
                fill={point.flagged ? "#a40018" : "#006da8"}
                stroke="white"
                tabIndex={0}
                role="button"
                className="ap-chart-point"
                aria-label={`${periodTime(point)} ${point.severity}`}
                onClick={() => setSelected(point.start)}
                onMouseEnter={() => setSelected(point.start)}
                onFocus={() => setSelected(point.start)}
                onKeyDown={event => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    setSelected(point.start);
                  }
                }}
              >
                <title>{periodTime(point)} | {point.logsChecked} logs</title>
              </circle>
            ))}

            {Array.from({length: 7}, (_, index) =>
              Math.round(index / 6 * Math.max(points.length - 1, 0))
            ).filter((index, position, values) =>
              values.indexOf(index) === position
            ).map(index => points[index] && (
              <text key={index} x={points[index].x} y="248" textAnchor="middle" className="ap-time-label">
                {time(points[index].start)}
              </text>
            ))}

          </svg>
        </div>

        <p className="ap-caption">
          Issue level represents detected severity. Gaps indicate no captured logs.
        </p>
      </section>

      <section className="ap-card">
        <div className="ap-card-header">
          <div className="ap-heading-with-count">
            <h2>Flagged time periods</h2>
            <span>{matching.length} periods</span>
          </div>

          <div className="ap-search">
            <Search size={16} />
            <input
              value={search}
              onChange={event => {
                setSearch(event.target.value);
                setFlaggedPage(1);
              }}
              placeholder="Search by app or issue..."
            />
          </div>
        </div>

        <div className="ap-table-scroll">
          <table className="ap-table">
            <thead>
              <tr>
                <th>Time period ↓</th>
                <th>Severity</th>
                <th>Logs checked</th>
                <th>What was noticed</th>
                <th>Summary</th>
              </tr>
            </thead>

            <tbody>
              {!matching.length && (
                <tr>
                  <td colSpan={5}>No matching flagged periods.</td>
                </tr>
              )}

              {visiblePeriods.map(period => (
                <tr key={period.start}>

                  <td className="ap-time-cell">{periodTime(period)}</td>
                  <td><Badge severity={period.severity} /></td>
                  <td>{number(period.logsChecked)}</td>

                  <td>
                    {period.issues.map(issue => (
                      <div
                        className="ap-table-issue"
                        key={JSON.stringify([issue.application, issue.title, issue.severity])}
                      >
                        <strong>{issue.title}</strong>

                        <div className="ap-issue-meta">
                          ({issue.application})
                          {issue.matchesSample && (
                            <span className="ap-sample-match">
                              Matches sample
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </td>

                  <td>
                    <button
                      className="ap-blue-button"
                      disabled={opening || !period.representativeIncidentId}
                      onClick={() => viewPeriod(period)}
                    >
                      View summary →
                    </button>
                  </td>

                </tr>
              ))}
            </tbody>
          </table>
        </div>
      
        <div className="ap-pagination">

          <span>
            Showing {matching.length ? flaggedStart + 1 : 0}
            {" - "}
            {Math.min(
              flaggedStart + flaggedPageSize,
              matching.length
            )} of {matching.length} periods
          </span>

          <div className="ap-pagination-buttons">

            <button
              className="secondary-button"
              disabled={currentFlaggedPage === 1}
              onClick={() => setFlaggedPage(1)}
            >
              First
            </button>

            <button
              className="secondary-button"
              disabled={currentFlaggedPage === 1}
              onClick={() =>
                setFlaggedPage(currentFlaggedPage - 1)
              }
            >
              Previous
            </button>

            <span>
              Page {currentFlaggedPage} of {flaggedTotalPages}
            </span>

            <button
              className="secondary-button"
              disabled={currentFlaggedPage >= flaggedTotalPages}
              onClick={() =>
                setFlaggedPage(currentFlaggedPage + 1)
              }
            >
              Next
            </button>

          </div>

        </div>

      </section>

    </div>
  );
}
