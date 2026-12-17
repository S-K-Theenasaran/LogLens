import {
  FileText,
  Database,
  Terminal,
  ExternalLink,
  Activity,
} from "lucide-react";

import "./IncidentReport.css";

function formatTime(timestamp) {
  const date = new Date(timestamp);

  return Number.isNaN(date.getTime())
    ? "Unknown time"
    : date.toLocaleString();
}

export default function IncidentReport({
  incident,
  logs = [],
  onViewLog,
}) {
  const report = incident.report;
  const trigger = incident.log;

  const relatedLogs = (report?.relatedLogs ?? []).map(
    reference => ({
      reference,
      log: logs.find(
        item => item.id === reference.logId
      ),
    })
  );

  const applications = [
    ...new Set([
      trigger?.application,
      ...relatedLogs.map(item => item.log?.application),
    ].filter(Boolean))
  ];

  const timeline = [
    ...(trigger ? [{
      log: trigger,
      description: "Triggering error",
    }] : []),

    ...relatedLogs
      .filter(item =>
        item.log && item.log.id !== trigger?.id
      )
      .map(item => ({
        log: item.log,
        description: item.reference.reason,
      })),
  ].sort((a, b) =>
    new Date(a.log.timestamp) -
    new Date(b.log.timestamp)
  );

  return (
    <div className="incident-report ir-report">

      {/* Investigation overview */}

      <div className="ir-overview-grid">

        <section className="ir-section">

          <h4>Applications in captured evidence</h4>

          {applications.map(application => (
            <div
              className="ir-application"
              key={application}
            >
              <Activity size={15} />
              <strong>{application}</strong>
            </div>
          ))}

        </section>

        <section className="ir-section">

          <h4>What happened first</h4>

          <div className="ir-timeline">

            {timeline.map(({ log, description }, index) => (
              <div
                className="ir-timeline-item"
                key={`${log.id}-${index}`}
              >
                <span className="ir-timeline-dot" />

                <div>

                  <small>
                    {formatTime(log.timestamp)}
                  </small>

                  <strong>{log.application}</strong>

                  <p>{log.message}</p>

                  {description && (
                    <small>{description}</small>
                  )}

                </div>

              </div>
            ))}

          </div>

        </section>

      </div>

      {/* Original triggering log */}

      <section className="ir-section">

        <div className="ir-section-heading">

          <h4>
            <Database size={16} />
            Triggering log
          </h4>

          <button
            className="secondary-button"
            onClick={() => onViewLog(trigger.id)}
            disabled={!trigger?.id}
          >
            Locate original log
          </button>

        </div>

        <small>Log ID: {trigger?.id}</small>

      </section>

      {/* Pending or failed investigation */}

      {!report && (

        <div className="ir-status">

          {incident.status === "failed"
            ? "AI investigation unavailable."
            : "Waiting for AI investigation results..."}

        </div>

      )}

      {report && (
        <>

          {/* Original AI explanations */}

          <div className="ir-summary-grid">

            <section className="ir-section">

              <div className="ir-section-label">
                AI summary: What happened
              </div>

              <h4>Technical explanation</h4>

              <p>
                {report.explanation || "Not available"}
              </p>

              <h4>Probable root cause</h4>

              <p>
                {report.cause || "Cause not established"}
              </p>

              <h4>Application impact</h4>

              <p>
                {report.impact || "Impact not established"}
              </p>

            </section>

            <section className="ir-section">

              <div className="ir-section-label">
                What you can do to fix it
              </div>

              <h4>Recommended solutions</h4>

              <ol className="ir-solutions">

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

              {(report.commands ?? []).map(
                (command, index) => (

                  <pre
                    className="diagnostic-command ir-command"
                    key={index}
                  >
                    {command}
                  </pre>

                )
              )}

            </section>

          </div>

          {/* Supporting evidence */}

          <section className="ir-section">

            <h4>Supporting evidence</h4>

            <p>
              {report.evidence || "No additional evidence"}
            </p>

          </section>

          {/* Related captured logs */}

          <section className="ir-section">

            <div className="ir-section-heading">

              <h4>
                <Database size={16} />
                Related captured logs
              </h4>

              <span className="ir-count">
                {relatedLogs.length} references
              </span>

            </div>

            {relatedLogs.length === 0 && (
              <p>No related captured logs identified.</p>
            )}

            {relatedLogs.map(({ reference, log }, index) => (

              <div
                className="related-log-card ir-related-log"
                key={`${reference.logId}-${index}`}
              >

                {log ? (

                  <>

                    <div className="related-log-header">

                      <span>{log.level}</span>

                      <span>
                        {formatTime(log.timestamp)}
                      </span>

                    </div>

                    <strong>{log.application}</strong>

                    <small className="ir-log-id">
                      Log ID: {log.id}
                    </small>

                    <div className="raw-error">
                      {log.message}
                    </div>

                    <h4>Why check this log?</h4>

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

            ))}

          </section>

          {/* Additional investigation sources */}

          <section className="ir-section">

            <h4>
              <FileText size={16} />
              Additional logs to inspect
            </h4>

            <ul>

              {(report.logsToCheck ?? []).map(
                (item, index) => (
                  <li key={index}>{item}</li>
                )
              )}

            </ul>

          </section>

          {report.uncertainty && (

            <section className="ir-section ir-uncertainty">

              <h4>Unconfirmed findings</h4>

              <p>{report.uncertainty}</p>

            </section>

          )}

        </>
      )}

    </div>
  );
}
