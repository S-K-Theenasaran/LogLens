import { useEffect } from "react";
import { Database } from "lucide-react";

export default function RabbitMQStreams({
  logs,
  selectedLogId,
  rabbitmqStatus="disconnected",
}) {
  const hasSelectedLog = logs.some(
    (log) => log.id === selectedLogId
  );

  // Scroll to the selected log from an incident report.
  useEffect(() => {
    if (!selectedLogId || !hasSelectedLog) return;

    const element = document.getElementById(
      `log-${selectedLogId}`
    );

    element?.scrollIntoView({
      behavior: "smooth",
      block: "center",
    });
  }, [selectedLogId, hasSelectedLog]);

  return (
    <div className="dashboard">
      <div className="dashboard-card">
        <div className="stat-heading">
          <h3>RabbitMQ connection</h3>
          <Database size={20} />
        </div>

<span
  className={`service-status ${
    rabbitmqStatus === "connected"
      ? "online"
      : "offline"
  }`}
>
  {rabbitmqStatus === "connected"
     ? "RabbitMQ connected"
     : "RabbitMQ not connected"}
</span>

        <p>
          Incoming messages will appear here as
          soon as the LogLens backend receives them.
        </p>
      </div>

      <div className="dashboard-card">
        <h3>Incoming log stream</h3>

        <p>{logs.length} messages received</p>

        {selectedLogId && hasSelectedLog && (
          <div className="selected-log-notice">
            Showing the log referenced in the
            incident investigation.
          </div>
        )}

        {selectedLogId && !hasSelectedLog && (
          <p>
            Requested log is not available in the
            current stream.
          </p>
        )}

        <div className="log-table-container">
          <table className="log-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Application</th>
                <th>Level</th>
                <th>Message</th>
              </tr>
            </thead>

            <tbody>
              {logs.length === 0 && (
                <tr>
                  <td colSpan={4}>
                    Waiting for incoming logs...
                  </td>
                </tr>
              )}

              {logs.map((log) => (
                <tr
                  key={log.id}
                  id={`log-${log.id}`}
                  className={
                    selectedLogId === log.id
                      ? "selected-log"
                      : ""
                  }
                >
                  <td>
                    {new Date(
                      log.timestamp
                    ).toLocaleString()}
                  </td>

                  <td>{log.application}</td>

                  <td>
                    <span
                      className={`log-level ${
                        String(log.level ?? "UNKNOWN")
                          .toLowerCase()
                      }`}
                    >
                      {log.level ?? "UNKNOWN"}
                    </span>
                  </td>

                  <td>{log.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}