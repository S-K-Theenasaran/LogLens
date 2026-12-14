import { BarChart3 } from "lucide-react";

import usePagedHistory from "../hooks/usePagedHistory";


export default function ErrorPatterns({
  incidents = [],
  notificationLevels = null,
}) {

  const history = usePagedHistory(
    "dashboard/patterns",
    20,
    true,
    incidents,
    true,
    notificationLevels
  );

  const patterns = history.items;


  function displayValue(value) {

    if (value === null || value === undefined) {
      return history.loading ? "..." : "—";
    }

    return value.toLocaleString();

  }


  return (
    <div className="dashboard">

      {/* ERROR PATTERN STATISTICS */}

      <div className="statistics-grid">

        <div className="dashboard-card">

          <div className="stat-heading">
            Unique error patterns
            <BarChart3 size={18} />
          </div>

          <div className="stat-value">
            {displayValue(history.uniquePatterns)}
          </div>

        </div>


        <div className="dashboard-card">

          <div className="stat-heading">
            Recurring errors
          </div>

          <div className="stat-value">
            {displayValue(history.recurringPatterns)}
          </div>

        </div>


        <div className="dashboard-card">

          <div className="stat-heading">
            Total detected errors
          </div>

          <div className="stat-value">
            {displayValue(history.totalErrors)}
          </div>

        </div>

      </div>


      {/* REQUEST ERROR */}

      {history.error && (

        <div className="dashboard-card">

          <p>{history.error}</p>

          <button onClick={history.retry}>
            Retry
          </button>

        </div>

      )}


      {/* HISTORICAL ERROR PATTERNS */}

      <div className="dashboard-card">

        <h3>Detected error patterns</h3>

        <p>
          Recurring application errors retrieved
          from stored incident records.
        </p>


        <div className="log-table-container">

          <table className="log-table">

            <thead>

              <tr>
                <th>Error pattern</th>
                <th>Application</th>
                <th>Occurrences</th>
                <th>Last detected</th>
              </tr>

            </thead>


            <tbody>

              {history.loading && !history.ready && (

                <tr>

                  <td colSpan={4}>
                    Loading error patterns...
                  </td>

                </tr>

              )}


              {history.ready &&
                !history.error &&
                patterns.length === 0 && (

                <tr>

                  <td colSpan={4}>
                    No error patterns detected
                    for the selected severities.
                  </td>

                </tr>

              )}


              {patterns.map((pattern) => (

                <tr
                  key={JSON.stringify([
                    pattern.application,
                    pattern.title,
                  ])}
                >

                  <td>{pattern.title}</td>

                  <td>{pattern.application}</td>

                  <td>{pattern.count}</td>

                  <td>
                    {new Date(
                      pattern.lastSeen
                    ).toLocaleString()}
                  </td>

                </tr>

              ))}

            </tbody>

          </table>

        </div>


        {/* PAGINATION */}

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "12px",
            marginTop: "20px",
            flexWrap: "wrap",
          }}
        >

          <span>
            {history.total} error patterns
          </span>


          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "12px",
            }}
          >

            <button
              onClick={history.first}
              disabled={
                history.page === 1 ||
                history.loading
              }
            >
              First
            </button>


            <button
              onClick={history.previous}
              disabled={
                history.page === 1 ||
                history.loading
              }
            >
              Previous
            </button>


            <span>
              Page {history.page} of{" "}
              {history.totalPages}
            </span>


            <button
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

      </div>

    </div>
  );

}