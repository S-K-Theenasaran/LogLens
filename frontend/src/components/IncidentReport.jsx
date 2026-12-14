import {
  FileText,
  Database,
  Terminal,
  ExternalLink,
} from "lucide-react";


export default function IncidentReport({
  incident,
  logs,
  onViewLog,
}) {
  const report = incident.report;

  return (
    <div className="incident-report">
      <h4>Triggering log</h4>

      <button
        className="secondary-button"
        onClick={() => onViewLog(incident.log.id)}
      >
        <Database size={14} />
        Locate original log
      </button>

      {!report && (
        <p>
          {incident.status === "failed"
            ? "AI investigation unavailable."
            : "Waiting for AI investigation results..."}
        </p>
      )}

      {report && (
        <>
          <h4>Technical explanation</h4>
          <p>{report.explanation || "Not available"}</p>

          <h4>Probable root cause</h4>
          <p>{report.cause || "Cause not established"}</p>

          <h4>Application impact</h4>
          <p>{report.impact || "Impact not established"}</p>

          <h4>Supporting evidence</h4>
          <p>{report.evidence || "No additional evidence"}</p>

          <h4>
            <Database size={16} />
            Related captured logs
          </h4>

          {(report.relatedLogs ?? []).length === 0 && (
            <p>No related captured logs identified.</p>
          )}

          {(report.relatedLogs ?? []).map((reference) => {
            const log = logs.find(
              (item) => item.id === reference.logId
            );

            return (
              <div
                className="related-log-card"
                key={reference.logId}
              >
                {log ? (
                  <>
                    <div className="related-log-header">
                      <span>{log.level}</span>

                      <span>
                        {new Date(
                          log.timestamp
                        ).toLocaleString()}
                      </span>
                    </div>

                    <strong>{log.application}</strong>

                    <div className="raw-error">
                      {log.message}
                    </div>

                    <p>{reference.reason}</p>

                    <button
                      className="secondary-button"
                      onClick={() => onViewLog(log.id)}
                    >
                      <ExternalLink size={14} />
                      View original log
                    </button>
                  </>
                ) : (
                  <p>
                    Referenced log {reference.logId} is
                    not available in the current stream.
                  </p>
                )}
              </div>
            );
          })}

          <h4>
            <FileText size={16} />
            Additional logs to inspect
          </h4>

          <ul>
            {(report.logsToCheck ?? []).map((item, index) => (
              <li key={index}>{item}</li>
            ))}
          </ul>

          <h4>Recommended solutions</h4>

          <ol>
            {(report.recommendations ?? []).map(
              (item, index) => (
                <li key={index}>{item}</li>
              )
            )}
          </ol>

          <h4>
            <Terminal size={16} />
            Diagnostic commands
          </h4>

          {(report.commands ?? []).length === 0 && (
            <p>No diagnostic commands provided.</p>
          )}

          {(report.commands ?? []).map((command, index) => (
            <pre className="diagnostic-command" key={index}>
              {command}
            </pre>
          ))}

          {report.uncertainty && (
            <>
              <h4>Unconfirmed findings</h4>
              <p>{report.uncertainty}</p>
            </>
          )}
        </>
      )}
    </div>
  );
}