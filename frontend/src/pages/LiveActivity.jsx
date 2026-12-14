import {
  Activity,
  CheckCircle,
  AlertTriangle,
  BrainCircuit,
} from "lucide-react";

import useDashboardSummary from "../hooks/useDashboardSummary";


export default function LiveActivity({
  logs,
  incidents,
  services = {},
  notificationLevels,
}) {

  const localAIReady =
    services.localAI === "ready";

  const aiAPIConnected =
    services.aiAPI === "connected";


  // Retrieve accurate database statistics.

  const {
    summary,
    loading,
    error,
    retry,
  } = useDashboardSummary(
    notificationLevels,
    logs[0]?.id,
    incidents
  );


  // Display only the latest 20 visible logs.

  const recentLogs = logs.slice(0, 20);


  const incidentMap = new Map(
    incidents.map((incident) => [
      incident.log.id,
      incident,
    ])
  );


  const statistics = [
    {
      title: "Logs received",
      value: summary?.totalLogs,
      icon: Activity,
    },
    {
      title: "Normal activity",
      value: summary?.normalLogs,
      icon: CheckCircle,
    },
    {
      title: "Errors detected",
      value: summary?.detectedErrors,
      icon: AlertTriangle,
    },
    {
      title: "AI summaries ready",
      value: summary?.completedInvestigations,
      icon: BrainCircuit,
    },
  ];


  return (
    <div className="dashboard">

      {/* AI service status */}

      <div className="analysis-grid">

        <div className="dashboard-card">

          <h3>Local log analyser layer</h3>

          <p>
            Detects errors immediately as incoming
            application logs are received.
          </p>

          <span
            className={`service-status ${
              localAIReady ? "online" : "offline"
            }`}
          >

            {localAIReady
              ? "Local AI running"
              : "Local AI unavailable"}

          </span>

        </div>


        <div className="dashboard-card">

          <h3>AI summary layer</h3>

          <p>
            Investigates detected errors independently
            and provides technical solutions.
          </p>

          <span
            className={`service-status ${
              aiAPIConnected ? "online" : "offline"
            }`}
          >

            {aiAPIConnected
              ? "AI API connected"
              : "AI API unavailable"}

          </span>

        </div>

      </div>


      {/* Statistics error handling */}

      {error && (

        <div className="dashboard-card">

          <p>{error}</p>

          <button
            className="secondary-button"
            onClick={retry}
          >
            Retry
          </button>

        </div>

      )}


      {/* Database statistics */}

      <div className="statistics-grid">

        {statistics.map(
          ({ title, value, icon: Icon }) => (

            <div
              className="dashboard-card"
              key={title}
            >

              <div className="stat-heading">

                <span>{title}</span>

                <Icon size={18} />

              </div>

              <div className="stat-value">

                {loading
                  ? "..."
                  : value == null
                  ? "—"
                  : value.toLocaleString()}

              </div>

            </div>

          )
        )}

      </div>


      {/* Recent application activity */}

      <div className="dashboard-card">

        <h3>Recent activity</h3>

        <p>
          Latest 20 visible application logs.
          Statistics reflect retained records.
        </p>


        {recentLogs.length === 0 ? (

          <p>Waiting for incoming application logs.</p>

        ) : (

          recentLogs.map((log) => {

            const incident =
              incidentMap.get(log.id);

            const isError =
              Boolean(log.isError || incident);

            const severity = String(
              incident?.severity ??
              log.severity ??
              "unknown"
            ).toLowerCase().trim();


            return (

              <div
                key={log.id}
                className="incident-row"
              >

                {isError ? (

                  <AlertTriangle
                    size={18}
                    color="#a40018"
                  />

                ) : (

                  <CheckCircle
                    size={18}
                    color="#16a34a"
                  />

                )}


                <div>

                  <strong>

                    {incident?.title ??
                      (isError
                        ? "Application error"
                        : "Normal activity")}

                  </strong>

                  <p>{log.message}</p>

                  <p>

                    {log.application}

                    {" · "}

                    {new Date(
                      log.timestamp
                    ).toLocaleTimeString()}

                  </p>


                  {isError && incident && (

                    <p>

                      {incident.status === "completed"

                        ? "Investigation completed"

                        : incident.status === "failed"

                        ? "Investigation unavailable"

                        : "Investigation in progress..."}

                    </p>

                  )}

                </div>


                {isError ? (

                  <span
                    className={`severity-tag ${severity}`}
                  >
                    {severity}
                  </span>

                ) : (

                  <span className="service-status online">
                    Normal
                  </span>

                )}

              </div>

            );

          })

        )}

      </div>

    </div>
  );
}