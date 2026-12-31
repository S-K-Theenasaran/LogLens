import ConnectApplication from "./pages/ConnectApplication";
import { useState, useEffect, useMemo } from "react";
import { Download, PauseCircle, PlayCircle } from "lucide-react";

import IncidentReport from "./components/IncidentReport";
import Sidebar from "./components/Sidebar";
import AlertPopup from "./components/AlertPopup";
import NotificationPreferences from "./components/NotificationPreferences";
import SlackPreferences from "./components/SlackPreferences";

import Alerts from "./pages/Alerts";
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
  "Connect Application": "Register applications and manage log ingestion keys.",
  "Live Activity":
    "Incoming app logs are checked by the local analyser, then summarized by AI when an issue is found.",

  Alerts:
    "Issues spotted by the local log analyser, with plain-English AI summaries on what happened and how to fix it.",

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

function Dashboard({
  user,
  onLogout,
  logoutPending,
  logoutError,
}) {

  const [activePage, setActivePage] =
    useState("Live Activity");

  const [monitoringSettings, setMonitoringSettings] =
    useState({
      application: "",
      sensitivity: "balanced",
      interval: 5,
    });

  const [monitoringApps, setMonitoringApps] =
    useState([]);

  const [liveViewPaused, setLiveViewPaused] =
    useState(false);

  const [alertDownloadReady, setAlertDownloadReady] =
    useState(false);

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


  const [alertsCollapsed, setAlertsCollapsed] = useState(false);

  const popupIds = allPopupIds.filter(

    (id) => visibleIncidentIds.has(id)

  );


  function markAllVisibleAsRead() {

    markNotificationsAsRead(
      notifications
    );

  }


  // ========================================
  // UPDATE LOG LENS SEVERITY PREFERENCES
  // ========================================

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

        const incident =
          liveIncidentMap.get(id);

        if (
          incident &&
          normalizeSeverity(
            incident.severity
          ) === normalizeSeverity(severity)
        ) {

          dismissNotification(id);

        }

      });


      // Close a disabled selected incident.

      if (
        selectedIncident &&
        normalizeSeverity(
          selectedIncident.severity
        ) === normalizeSeverity(severity)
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

          setSelectedLogError(
            error.message
          );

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

    setSelectedIncident(null);

    logHistory.first();

  }


  // ========================================
  // PAGE CONTENT
  // ========================================

  function renderPage() {

    switch (activePage) {
      case "Connect Application":
        return <ConnectApplication />;



      // ====================================
      // LIVE ACTIVITY
      // ====================================

      case "Live Activity":

        return (
          <LiveActivity
            services={services}
            notificationLevels={notificationLevels}
            monitoringSettings={monitoringSettings}
            paused={liveViewPaused}
            onApplications={setMonitoringApps}
          />
        );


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

        return (
          <div className="dashboard">

            {notificationError && (
              <div className="dashboard-card" role="alert">
                <p>{notificationError}</p>

                <button
                  className="secondary-button"
                  onClick={retryNotifications}
                >
                  Retry notifications
                </button>
              </div>
            )}

            <Alerts
              monitoringSettings={monitoringSettings}
              notificationLevels={notificationLevels}
              notifications={notifications}
              onViewIncident={viewIncident}
              onMarkAsRead={markAsRead}
              onOpenIncidents={() => navigate("Incidents")}
              onApplications={setMonitoringApps}
              onReportReady={setAlertDownloadReady}
              showDownloadButton={false}
            />

            <details className="ll-notification-settings">
              <summary>
                Notification settings - {notifications.length} unread
              </summary>

              <NotificationPreferences
                selectedLevels={notificationLevels}
                onChange={updateSeverityPreference}
                loaded={preferencesLoaded}
                saving={preferencesSaving}
                error={preferencesError}
                onRetry={retryPreferences}
              />

              <SlackPreferences />

              <div className="alerts-toolbar">
                <span>
                  {notifications.length} unread notifications
                </span>

                <button
                  className="secondary-button"
                  onClick={markAllVisibleAsRead}
                  disabled={!notifications.length}
                >
                  Mark all as read
                </button>
              </div>

            </details>

          </div>
        );

      case "Incidents":

        return (

          <div className="dashboard">


            {/* ============================= */}
            {/* NOTIFICATION PREFERENCES      */}
            {/* ============================= */}

            {activePage === "Alerts" && (

              <>

                {/* LogLens dashboard preferences */}

                <NotificationPreferences

                  selectedLevels={
                    notificationLevels
                  }

                  onChange={
                    updateSeverityPreference
                  }

                  loaded={
                    preferencesLoaded
                  }

                  saving={
                    preferencesSaving
                  }

                  error={
                    preferencesError
                  }

                  onRetry={
                    retryPreferences
                  }

                />


                {/* Independent Slack preferences */}

                <SlackPreferences />

              </>

            )}


            {/* ============================= */}
            {/* NOTIFICATION ERRORS           */}
            {/* ============================= */}

            {notificationError && (

              <div

                className="dashboard-card"

                role="alert"

              >

                <h3>
                  Notification synchronization failed
                </h3>

                <p>{notificationError}</p>

                <button

                  type="button"

                  className="secondary-button"

                  onClick={retryNotifications}

                >

                  Retry synchronization

                </button>

              </div>

            )}


            {/* ============================= */}
            {/* NOTIFICATION MANAGEMENT       */}
            {/* ============================= */}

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


            {/* ============================= */}
            {/* SELECTED INCIDENT NAVIGATION  */}
            {/* ============================= */}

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


            {/* ============================= */}
            {/* EMPTY STATE                   */}
            {/* ============================= */}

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


            {/* ============================= */}
            {/* INCIDENT CARDS                */}
            {/* ============================= */}

            {activePage === "Alerts" && (
              <Alerts
                incidents={visibleIncidents}
                liveIncidents={filteredIncidents}
                notifications={notifications}
                onViewIncident={viewIncident}
                onMarkAsRead={markAsRead}
              />
            )}

            {activePage === "Incidents" &&
              visibleIncidents.map((incident) => {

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


            {/* ============================= */}
            {/* PAGINATION                    */}
            {/* ============================= */}

            {!hasSelectedIncident && (

              <Pagination
                history={incidentHistory}
              />

            )}

          </div>

        );


      // ====================================
      // DEFAULT PAGE
      // ====================================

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
        services={services}
        applications={monitoringApps}
        monitoringSettings={monitoringSettings}
        onMonitoringChange={setMonitoringSettings}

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

              {logoutPending

                ? "Signing out..."

                : "Sign out"}

            </button>

          </div>


          {logoutError && (

            <div

              className="auth-error"

              role="alert"

            >

              {logoutError}

            </div>

          )}


          <div className="ll-page-heading">

            <div>
              <h1>{activePage}</h1>
              <p>{descriptions[activePage]}</p>
            </div>

            {activePage === "Alerts" && (
              <button
                type="submit"
                form="alerts-download-form"
                className="ll-page-action"
                disabled={!alertDownloadReady}
              >
                <Download size={17} />
                Download report
              </button>
            )}

            {activePage === "Live Activity" && (
              <button
                type="button"
                className="ll-page-action"
                onClick={() =>
                  setLiveViewPaused(previous => !previous)
                }
              >
                {liveViewPaused
                  ? <PlayCircle size={18} />
                  : <PauseCircle size={18} />}

                {liveViewPaused
                  ? "Resume live view"
                  : "Pause live view"}
              </button>
            )}

          </div>

        </header>


        <section className="page-content">

          {renderPage()}

        </section>

      </main>


      {/* ================================== */}
      {/* GLOBAL REAL-TIME POP-UPS           */}
      {/* ================================== */}

      <>
        {popupIds.length > 0 && alertsCollapsed && (
          <button
            className="alert-panel-launcher"
            onClick={() => setAlertsCollapsed(false)}
          >
            Active alerts ({popupIds.length})
          </button>
        )}

        {popupIds.length > 0 && !alertsCollapsed && (
          <aside className="alert-side-panel">

            <div className="alert-panel-header">
              <div>
                <strong>Active alerts</strong>
                <span>{popupIds.length} notifications</span>
              </div>

              <button
                className="secondary-button"
                onClick={() => setAlertsCollapsed(true)}
                aria-label="Minimize alert panel"
              >
                Minimize
              </button>
            </div>

            <div className="alert-panel-actions">
              <button
                className="secondary-button"
                onClick={() => {
                  allPopupIds.forEach(id => dismissNotification(id));
                }}
              >
                Close All
              </button>
            </div>

            <div className="alert-panel-list">
              {popupIds.map(id => {
                const incident = liveIncidentMap.get(id);

                if (!incident) return null;

                return (
                  <AlertPopup
                    key={id}
                    incident={incident}
                    onClose={() => dismissNotification(id)}
                    onView={() => viewIncident(incident)}
                  />
                );
              })}
            </div>

          </aside>
        )}
      </>

    </div>

  );

}

export default Dashboard;
