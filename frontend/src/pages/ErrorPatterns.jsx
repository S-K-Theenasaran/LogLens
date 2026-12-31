import { useState } from "react";

import {
  BarChart3,
  Activity,
  AlertTriangle,
  Download,
  Search,
} from "lucide-react";

import usePagedHistory from "../hooks/usePagedHistory";

import "./ErrorPatterns.css";

function formatDate(value) {
  if (!value) return "Not available";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "Not available"
    : date.toLocaleString();
}

export default function ErrorPatterns({
  incidents = [],
  notificationLevels = null,
}) {
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState("latest");

  const history = usePagedHistory(
    "dashboard/patterns",
    20,
    true,
    incidents,
    true,
    notificationLevels
  );

  const patterns = history.items ?? [];

  function displayValue(value) {
    if (value === null || value === undefined) {
      return history.loading ? "..." : "-";
    }

    return value.toLocaleString();
  }

  const mostFrequent = [...patterns].sort(
    (a, b) => b.count - a.count
  )[0];

  const newest = [...patterns].sort(
    (a, b) =>
      new Date(b.lastSeen) - new Date(a.lastSeen)
  )[0];

  const visiblePatterns = patterns.filter(pattern =>
    [
      pattern.title,
      pattern.application,
    ]
      .join(" ")
      .toLowerCase()
      .includes(search.trim().toLowerCase())
  ).sort((a, b) => {
    switch (sortBy) {
      case "occurrences":
        return b.count - a.count;

      case "application":
        return String(a.application).localeCompare(
          String(b.application)
        );

      case "name":
        return String(a.title).localeCompare(
          String(b.title)
        );

      default:
        return new Date(b.lastSeen) -
          new Date(a.lastSeen);
    }
  });

  function exportPatterns() {
    const data = {
      generatedAt: new Date().toISOString(),
      scope: "Matching error patterns on current page",
      patterns: visiblePatterns,
    };

    const blob = new Blob(
      [JSON.stringify(data, null, 2)],
      { type: "application/json" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "loglens-error-patterns.json";

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(
      () => URL.revokeObjectURL(url),
      1000
    );
  }

  const statistics = [
    {
      title: "Unique error patterns",
      value: history.uniquePatterns,
      icon: BarChart3,
    },
    {
      title: "Recurring errors",
      value: history.recurringPatterns,
      icon: Activity,
    },
    {
      title: "Total detected errors",
      value: history.totalErrors,
      icon: AlertTriangle,
    },
  ];

  return (
    <div className="ep-page">

      <div className="statistics-grid">

        {statistics.map(
          ({ title, value, icon: Icon }) => (

            <div className="dashboard-card" key={title}>

              <div className="stat-heading">
                {title}
                <Icon size={18} />
              </div>

              <div className="stat-value">
                {displayValue(value)}
              </div>

            </div>

          )
        )}

      </div>

      {history.error && (
        <div className="dashboard-card" role="alert">

          <p>{history.error}</p>

          <button
            className="secondary-button"
            onClick={history.retry}
          >
            Retry
          </button>

        </div>
      )}

      <div className="ep-overview-grid">

        <section className="ep-card">

          <div className="ep-heading">
            <Activity size={16} />
            Normal log patterns
          </div>

          <div className="ep-card-body">

            <span className="ep-badge neutral">
              Not tracked
            </span>

            <h3>Normal activity patterns</h3>

            <p>
              The current pattern service groups
              detected errors only.
            </p>

          </div>

        </section>

        <section className="ep-card">

          <div className="ep-heading">
            <BarChart3 size={16} />
            Most frequent error
          </div>

          <div className="ep-card-body">

            {mostFrequent ? (
              <>
                <span className="ep-badge warning">
                  {mostFrequent.count} occurrences
                </span>

                <h3>{mostFrequent.title}</h3>

                <p>{mostFrequent.application}</p>

                <small>Among current page records</small>
              </>
            ) : (
              <p>No available error patterns.</p>
            )}

          </div>

        </section>

        <section className="ep-card">

          <div className="ep-heading">
            <AlertTriangle size={16} />
            Latest unusual pattern
          </div>

          <div className="ep-card-body">

            {newest ? (
              <>
                <span className="ep-badge unusual">
                  Detected error
                </span>

                <h3>{newest.title}</h3>

                <p>{newest.application}</p>

                <small>
                  {formatDate(newest.lastSeen)}
                </small>

                <small>
                  Latest on current page
                </small>
              </>
            ) : (
              <p>No available unusual patterns.</p>
            )}

          </div>

        </section>

      </div>

      <section className="ep-card">

        <div className="ep-table-heading">

          <div>

            <h3>Recognized error patterns</h3>

            <small>
              Patterns derived from stored incidents.
            </small>

          </div>

          <div className="ep-controls">

            <div className="ep-search">

              <Search size={15} />

              <input
                value={search}
                onChange={event =>
                  setSearch(event.target.value)
                }
                placeholder="Search current page..."
                aria-label="Search error patterns"
              />

            </div>

            <select
              value={sortBy}
              onChange={event =>
                setSortBy(event.target.value)
              }
              aria-label="Sort error patterns"
            >
              <option value="latest">
                Latest detected
              </option>

              <option value="occurrences">
                Most frequent
              </option>

              <option value="application">
                Application
              </option>

              <option value="name">
                Pattern name
              </option>
            </select>

            <button
              className="secondary-button"
              onClick={exportPatterns}
              disabled={!visiblePatterns.length}
            >
              <Download size={14} />
              Export
            </button>

          </div>

        </div>

        <div className="la-table-scroll">

          <table className="la-table ep-table">

            <thead>

              <tr>
                <th>Pattern description</th>
                <th>Application</th>
                <th>Times seen</th>
                <th>Status</th>
                <th>Last detected</th>
              </tr>

            </thead>

            <tbody>

              {history.loading && !history.ready && (
                <tr>
                  <td colSpan={5}>
                    Loading error patterns...
                  </td>
                </tr>
              )}

              {history.ready &&
                !history.error &&
                visiblePatterns.length === 0 && (
                  <tr>
                    <td colSpan={5}>
                      No matching error patterns.
                    </td>
                  </tr>
                )}

              {visiblePatterns.map(pattern => (

                <tr
                  key={JSON.stringify([
                    pattern.application,
                    pattern.title,
                  ])}
                >

                  <td>
                    <strong>{pattern.title}</strong>
                  </td>

                  <td>{pattern.application}</td>

                  <td>
                    {displayValue(pattern.count)}
                  </td>

                  <td>

                    <span
                      className={`ep-badge ${
                        pattern.count > 1
                          ? "warning"
                          : "unusual"
                      }`}
                    >
                      {pattern.count > 1
                        ? "Recurring"
                        : "Single occurrence"}
                    </span>

                  </td>

                  <td>
                    {formatDate(pattern.lastSeen)}
                  </td>

                </tr>

              ))}

            </tbody>

          </table>

        </div>

        <div className="ep-pagination">

          <span>
            {visiblePatterns.length} visible /
            {" "}{history.total ?? 0} stored patterns
          </span>

          <div className="pagination-buttons">

            <button
              className="secondary-button"
              onClick={history.first}
              disabled={
                history.page <= 1 || history.loading
              }
            >
              First
            </button>

            <button
              className="secondary-button"
              onClick={history.previous}
              disabled={
                history.page <= 1 || history.loading
              }
            >
              Previous
            </button>

            <span>
              Page {history.page} of {history.totalPages}
            </span>

            <button
              className="secondary-button"
              onClick={history.next}
              disabled={
                history.page >= history.totalPages ||
                history.loading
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
