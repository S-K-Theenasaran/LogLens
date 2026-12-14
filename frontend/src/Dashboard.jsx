import { useState, useEffect, useMemo } from "react";

import IncidentReport from "./components/IncidentReport";
import Sidebar from "./components/Sidebar";
import AlertPopup from "./components/AlertPopup";
import NotificationPreferences from "./components/NotificationPreferences";

import ErrorPatterns from "./pages/ErrorPatterns";
import SampleErrors from "./pages/SampleErrors";
import LiveActivity from "./pages/LiveActivity.jsx";
import RabbitMQStreams from "./pages/RabbitMQStreams";

import useLiveLogs from "./hooks/useLiveLogs";

import usePagedHistory, {
  getHistory,
} from "./hooks/usePagedHistory";

import "./styles/global.css";


const descriptions = {
  "Live Activity":
    "Monitor incoming application logs in real time.",

  Alerts:
    "View errors detected by the local AI.",

  Incidents:
    "Review AI investigations and technical solutions.",

  "Error Patterns":
    "Identify recurring application errors.",

  "Sample Errors":
    "Manage reference error examples.",

  "RabbitMQ Streams":
    "Monitor incoming RabbitMQ messages.",
};


// ==========================================
// SEVERITY HELPERS
// ==========================================

function normalizeSeverity(severity) {
  return String(severity ?? "")
    .toLowerCase()
    .trim();
}

function matchesSeverity(item, levels) {
  return levels.includes(
    normalizeSeverity(item.severity)
  );
}

function isVisibleLog(log, levels) {
  if (!log.isError) {
    return true;
  }

  return matchesSeverity(log, levels);
}


// ==========================================
// PAGINATION CONTROLS
// ==========================================

function Pagination({ history }) {

  if (!history.ready) return null;

  const start =
    history.total === 0
      ? 0
      : (history.page - 1) *
          history.pageSize + 1;

  const end = Math.min(
    history.page * history.pageSize,
    history.total
  );

  return (
    <div className="pagination-toolbar">

      <span>
       Showing {start}–{end} of {history.total}
      </span>

      <div className="pagination-buttons">

        <button
          className="secondary-button"
          disabled={history.page <= 1}
          onClick={history.previous}
        >
          Previous
        </button>

        <span>
          Page {history.page} of {history.totalPages}
        </span>

        <button
          className="secondary-button"
          disabled={
            history.page >= history.totalPages
          }
          onClick={history.next}
        >
          Next
        </button>

      </div>
    </div>
  );
}


// ==========================================
// HISTORY STATUS
// ==========================================

function HistoryStatus({ history }) {

  if (history.error) {
    return (
      <div className="dashboard-card">

        <p>{history.error}</p>

        <button
          className="secondary-button"
          onClick={history.retry}
        >
          Retry
        </button>

      </div>
    );
  }

  if (!history.ready) {
    return (
      <div className="dashboard-card">
        Loading records...
      </div>
    );
  }

  return null;
}


// ==========================================
// MERGE SAVED AND LIVE INCIDENTS
// ==========================================

function mergeIncident(saved, live) {

  if (!live) return saved;

  if (
    saved.status === "completed" &&
    live.status !== "completed"
  ) {
    return saved;
  }

  if (
    saved.status === "failed" &&
    live.status === "investigating"
  ) {
    return saved;
  }

  return {
    ...saved,
    ...live,
  };
}


// ==========================================
// MAIN APPLICATION
// ==========================================

function Dashboard({ user, onLogout, logoutPending, logoutError }) {

  const [activePage, setActivePage] =
    useState("Live Activity");

  const [selectedIncident, setSelectedIncident] =
    useState(null);

  const [selectedLogId, setSelectedLogId] =
    useState(null);

  const [selectedLog, setSelectedLog] =
    useState(null);

  const [selectedLogError, setSelectedLogError] =
    useState("");

  const [evidenceLogs, setEvidenceLogs] =
    useState([]);


  // ========================================
  // OPTIMIZED REAL-TIME EVENTS
  // ========================================

  const {
    logs,
    incidents,

    notifications: allNotifications,
    popupIds: allPopupIds,
    notificationSeverities,

    connectionStatus,
    services,

   notificationLevels,
   setNotificationLevel,

   preferencesLoaded,
   preferencesSaving,
   preferencesError,
   retryPreferences,

   notificationError,
   retryNotifications,

    dismissNotification,
    markAsRead,
    markNotificationsAsRead,

  } = useLiveLogs(selectedIncident);


  // ========================================
  // FILTER LIVE INCIDENTS
  // ========================================

  const filteredIncidents = useMemo(() => {

    return incidents.filter((incident) =>
      matchesSeverity(
        incident,
        notificationLevels
      )
    );

  }, [incidents, notificationLevels]);


  // ========================================
  // FILTER LIVE LOGS
  // ========================================

  const filteredLogs = useMemo(() => {

    return logs.filter((log) =>
      isVisibleLog(
        log,
        notificationLevels
      )
    );

  }, [logs, notificationLevels]);


  // ========================================
  // FILTERED HISTORY PAGINATION
  // ========================================

  const incidentHistory = usePagedHistory(
    "incidents",
    10,

    activePage === "Alerts" ||
      activePage === "Incidents",

    incidents,
    true,
    notificationLevels
  );

  const logHistory = usePagedHistory(
    "logs",
    50,

    activePage === "RabbitMQ Streams" &&
      !selectedLogId,

    logs[0]?.id,
    false,
    notificationLevels
  );


  // ========================================
  // LIVE INCIDENT LOOKUP
  // ========================================

  const liveIncidentMap = useMemo(() => {

    return new Map(
      incidents.map((incident) => [
        incident.id,
        incident,
      ])
    );

  }, [incidents]);


  // ========================================
  // VISIBLE NOTIFICATIONS AND POP-UPS
  // ========================================

  const visibleIncidentIds = useMemo(() => {

    return new Set(
      filteredIncidents.map(
        (incident) => incident.id
      )
    );

  }, [filteredIncidents]);


  // Unread notifications remain available
  // even after incidents leave the live cache.

  const notifications = allNotifications.filter(
    (id) =>
      notificationLevels.includes(
        notificationSeverities.get(id)
      )
  );


  const popupIds = allPopupIds.filter(
    (id) => visibleIncidentIds.has(id)
  );


  function markAllVisibleAsRead() {
    markNotificationsAsRead(notifications);
  }


 async function updateSeverityPreference(
  severity,
  enabled
) {

  const saved = await setNotificationLevel(
    severity,
    enabled
  );

  if (!saved) return;

  if (!enabled) {

    // Dismiss pop-ups for disabled severities.

    allPopupIds.forEach((id) => {

      const incident = liveIncidentMap.get(id);

      if (
        incident &&
        normalizeSeverity(incident.severity) ===
          normalizeSeverity(severity)
      ) {
        dismissNotification(id);
      }

    });

    // Close a disabled selected incident.

    if (
      selectedIncident &&
      normalizeSeverity(selectedIncident.severity) ===
        normalizeSeverity(severity)
    ) {
      setSelectedIncident(null);
    }

  }

}


  // ========================================
  // FILTER PAGINATED INCIDENTS
  // ========================================

  const paginatedIncidents =
    incidentHistory.items

      .map((incident) =>
        mergeIncident(
          incident,
          liveIncidentMap.get(incident.id)
        )
      )

      .filter((incident) =>
        matchesSeverity(
          incident,
          notificationLevels
        )
      );


  const selectedIncidentDetails =
    selectedIncident

      ? mergeIncident(

          paginatedIncidents.find(
            (item) =>
              item.id === selectedIncident.id
          ) || selectedIncident,

          liveIncidentMap.get(
            selectedIncident.id
          )
        )

      : null;


  const hasSelectedIncident =
    selectedIncidentDetails &&
    matchesSeverity(
      selectedIncidentDetails,
      notificationLevels
    );


  const visibleIncidents =
    hasSelectedIncident
      ? [selectedIncidentDetails]
      : paginatedIncidents;


  // ========================================
  // RETRIEVE INVESTIGATION EVIDENCE
  // ========================================

  const evidenceKey = JSON.stringify(

    activePage === "Incidents"

      ? [
          ...new Set(

            visibleIncidents.flatMap(
              (incident) =>

                (
                  incident.report?.relatedLogs ??
                  []
                )

                  .map(
                    (reference) =>
                      reference.logId
                  )

                  .filter(Boolean)
            )

          ),
        ].sort()

      : []
  );


  useEffect(() => {

    const controller =
      new AbortController();

    const ids = JSON.parse(evidenceKey);

    setEvidenceLogs([]);

    if (ids.length === 0) {
      return;
    }

    Promise.allSettled(

      ids.map((id) =>
        getHistory(
          `logs/${encodeURIComponent(id)}`,
          controller.signal
        )
      )

    ).then((results) => {

      if (controller.signal.aborted) {
        return;
      }

      setEvidenceLogs(

        results

          .filter(
            (result) =>
              result.status === "fulfilled"
          )

          .map(
            (result) => result.value
          )
      );

    });

    return () => controller.abort();

  }, [evidenceKey]);


  // Preserve original investigation evidence.

  const reportLogs = [
    ...evidenceLogs,
    ...logs,
  ];


  // ========================================
  // RETRIEVE A SPECIFIC LOG
  // ========================================

  useEffect(() => {

    if (!selectedLogId) return;

    const controller =
      new AbortController();

    setSelectedLog(null);
    setSelectedLogError("");

    getHistory(
      `logs/${encodeURIComponent(selectedLogId)}`,
      controller.signal
    )

      .then((log) => {

        if (!controller.signal.aborted) {
          setSelectedLog(log);
        }

      })

      .catch((error) => {

        if (
          !controller.signal.aborted &&
          error.name !== "AbortError"
        ) {
          setSelectedLogError(error.message);
        }

      });

    return () => controller.abort();

  }, [selectedLogId]);


  // ========================================
  // PAGE NAVIGATION
  // ========================================

  function navigate(page) {

    setSelectedIncident(null);
    setSelectedLogId(null);

    if (
      page === "Alerts" ||
      page === "Incidents"
    ) {
      incidentHistory.first();
    }

    if (page === "RabbitMQ Streams") {
      logHistory.first();
    }

    setActivePage(page);
  }


  function viewIncident(incident) {

    if (
      !matchesSeverity(
        incident,
        notificationLevels
      )
    ) {
      return;
    }

    setSelectedIncident(incident);
    setSelectedLogId(null);

    setActivePage("Incidents");

    markAsRead(incident.id);
    dismissNotification(incident.id);
  }


  function viewLog(logId) {

    setSelectedLogId(logId);
    setSelectedIncident(null);

    setActivePage("RabbitMQ Streams");
  }


  function viewAllLogs() {

    setSelectedLogId(null);
    setSelectedLog(null);

    logHistory.first();
  }


  // ========================================
  // PAGE CONTENT
  // ========================================

  function renderPage() {

    switch (activePage) {


      // ====================================
      // LIVE ACTIVITY
      // ====================================

      case "Live Activity":

        return (
          <LiveActivity

            logs={filteredLogs}

            incidents={filteredIncidents}

            services={services}

            notificationLevels={
              notificationLevels
            }

          />
        );


      // ====================================
      // ERROR PATTERNS
      // ====================================

      case "Error Patterns":

        return (
          <ErrorPatterns

            incidents={filteredIncidents}

            notificationLevels={
              notificationLevels
            }

          />
        );


      // ====================================
      // SAMPLE ERRORS
      // ====================================

      case "Sample Errors":

        return <SampleErrors />;


      // ====================================
      // RABBITMQ STREAMS
      // ====================================

      case "RabbitMQ Streams": {

        const focusedLog =
          selectedLog?.id === selectedLogId

            ? selectedLog

            : logs.find(
                (log) =>
                  log.id === selectedLogId
              );


        const visibleLogs = selectedLogId

          ? focusedLog
            ? [focusedLog]
            : []

          : logHistory.items.filter(
              (log) =>
                isVisibleLog(
                  log,
                  notificationLevels
                )
            );


        return (
          <>

            {selectedLogId ? (

              <>

                <button
                  className="secondary-button"
                  onClick={viewAllLogs}
                >
                  View all logs
                </button>

                {!focusedLog && (

                  <div className="dashboard-card">
                    {selectedLogError ||
                      "Loading original log..."}
                  </div>

                )}

              </>

            ) : (

              <HistoryStatus
                history={logHistory}
              />

            )}


            <RabbitMQStreams

              logs={visibleLogs}

              selectedLogId={selectedLogId}

              rabbitmqStatus={
                services.rabbitmq
              }

            />


            {!selectedLogId && (

              <Pagination
                history={logHistory}
              />

            )}

          </>
        );
      }


      // ====================================
      // ALERTS AND INCIDENT REPORTS
      // ====================================

      case "Alerts":
      case "Incidents":

        return (
          <div className="dashboard">

            {/* Severity preferences */}

            {activePage === "Alerts" && (

             <NotificationPreferences
              selectedLevels={notificationLevels}
              onChange={updateSeverityPreference}
              loaded={preferencesLoaded}
              saving={preferencesSaving}
              error={preferencesError}
              onRetry={retryPreferences}
              />      
            )}


            {/* Notification management */}
            {notificationError && (

  <div
    className="dashboard-card"
    role="alert"
  >

    <h3>Notification synchronization failed</h3>

    <p>{notificationError}</p>

    <button
      type="button"
      onClick={retryNotifications}
    >
      Retry synchronization
    </button>

  </div>

)}

            {activePage === "Alerts" && (

              <div className="alerts-toolbar">

                <span>
                  {notifications.length} unread
                  notifications
                </span>

                <button

                  className="secondary-button"

                  onClick={
                    markAllVisibleAsRead
                  }

                  disabled={
                    notifications.length === 0
                  }

                >
                  Mark all as read
                </button>

              </div>

            )}


            {/* Selected incident navigation */}

            {hasSelectedIncident ? (

              <button

                className="secondary-button"

                onClick={() => {

                  setSelectedIncident(null);

                  incidentHistory.first();

                }}

              >
                View all incidents
              </button>

            ) : (

              <HistoryStatus
                history={incidentHistory}
              />

            )}


            {/* Empty state */}

            {incidentHistory.ready &&
              visibleIncidents.length === 0 && (

                <div className="dashboard-card">

                  <h3>
                    {activePage === "Alerts"
                      ? "No visible alerts"
                      : "No visible incidents"}
                  </h3>

                  <p>
                    {notificationLevels.length === 0
                      ? "No severity levels are enabled."
                      : "No records match your selected severity levels."}
                  </p>

                </div>

              )}


            {/* Incident cards */}

            {visibleIncidents.map((incident) => {

              const isUnread =
                notifications.includes(
                  incident.id
                );

              return (

                <div
                  className="dashboard-card"
                  key={incident.id}
                >

                  <h3>{incident.title}</h3>


                  {isUnread && (

                    <span className="unread-indicator">
                      New
                    </span>

                  )}


                  <span
                    className={`severity-tag ${normalizeSeverity(
                      incident.severity
                    )}`}
                  >
                    {incident.severity}
                  </span>


                  <p>
                    {incident.log.application}
                  </p>


                  <p>
                    {new Date(
                      incident.log.timestamp
                    ).toLocaleString()}
                  </p>


                  <div className="raw-error">
                    {incident.log.message}
                  </div>


                  <p>
                    {incident.status === "investigating"

                      ? "AI investigation queued or in progress..."

                      : incident.status === "completed"

                      ? "Investigation completed"

                      : incident.status === "failed"

                      ? "Investigation unavailable"

                      : "Waiting for investigation"}
                  </p>


                  {/* Alert actions */}

                  {activePage === "Alerts" && (

                    <div className="alert-actions">

                      <button

                        className="primary-button"

                        onClick={() =>
                          viewIncident(incident)
                        }

                      >
                        View investigation
                      </button>


                      {isUnread && (

                        <button

                          className="secondary-button"

                          onClick={() =>
                            markAsRead(incident.id)
                          }

                        >
                          Mark as read
                        </button>

                      )}

                    </div>

                  )}


                  {/* AI investigation report */}

                  {activePage === "Incidents" && (

                    <IncidentReport

                      incident={incident}

                      logs={reportLogs}

                      onViewLog={viewLog}

                    />

                  )}

                </div>

              );

            })}


            {/* Pagination */}

            {!hasSelectedIncident && (

              <Pagination
                history={incidentHistory}
              />

            )}

          </div>
        );


      default:

        return (
          <div className="placeholder-card">

            <h2>{activePage}</h2>

            <p>
              This page is under development.
            </p>

          </div>
        );
    }
  }


  // ========================================
  // APPLICATION LAYOUT
  // ========================================

  return (
    <div className="app-layout">

      <Sidebar

        activePage={activePage}

        setActivePage={navigate}

        notificationCount={
          notifications.length
        }

        connectionStatus={
          connectionStatus
        }

      />


      <main className="main-content">

        <header className="page-header">

          <div className="dashboard-account">

            <div className="dashboard-user">
              <strong>{user.fullName}</strong>
              <span>{user.email}</span>
            </div>

            <button
              className="dashboard-logout"
              onClick={onLogout}
              disabled={logoutPending}
            >
              {logoutPending ? "Signing out..." : "Sign out"}
            </button>

          </div>

          {logoutError && (
            <div className="auth-error" role="alert">
              {logoutError}
            </div>
          )}

          <h1>{activePage}</h1>

          <p>
            {descriptions[activePage]}
          </p>

        </header>


        <section className="page-content">

          {renderPage()}

        </section>

      </main>


      {/* Global real-time pop-ups */}

      <div className="notification-container">

        {popupIds.map((id) => {

          const incident =
            liveIncidentMap.get(id);

          if (!incident) return null;

          return (

            <AlertPopup

              key={id}

              incident={incident}

              onClose={() =>
                dismissNotification(id)
              }

              onView={() =>
                viewIncident(incident)
              }

            />

          );

        })}

      </div>

    </div>
  );
}

export default Dashboard;
