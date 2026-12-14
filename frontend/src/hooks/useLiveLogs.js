import {
  useReducer,
  useEffect,
  useState,
  useRef,
} from "react";

import {
  connectEventStream,
} from "../services/eventStream";

import {
  getUserPreferences,
  saveUserPreferences,
} from "../services/authService";

import {
  getUnreadNotifications,
  markNotificationAsRead,
  markNotificationsAsRead as saveNotificationsAsRead,
} from "../services/notificationService";


const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
];

const MAX_LOGS_PER_CATEGORY = 20;

const MAX_INCIDENTS_PER_SEVERITY = 50;

const NOTIFICATION_SYNC_INTERVAL = 15000;


// ==========================================
// SEVERITY HELPERS
// ==========================================

function normalizeSeverity(severity) {

  const value = String(severity ?? "")
    .toLowerCase()
    .trim();

  return SEVERITIES.includes(value)
    ? value
    : "unknown";

}


// ==========================================
// LIMIT LIVE LOG MEMORY
// ==========================================

function trimLogs(logs) {

  const counts = new Map();

  return logs.filter((log) => {

    const category = log.isError
      ? normalizeSeverity(log.severity)
      : "normal";

    const count = counts.get(category) ?? 0;

    if (count >= MAX_LOGS_PER_CATEGORY) {
      return false;
    }

    counts.set(category, count + 1);

    return true;

  });

}


// ==========================================
// LIMIT LIVE INCIDENT MEMORY
// ==========================================

function trimIncidents(
  incidents,
  popupIds,
  pinnedIncidentId
) {

  const counts = new Map();

  const protectedIds = new Set(popupIds);

  if (pinnedIncidentId) {
    protectedIds.add(pinnedIncidentId);
  }

  return incidents.filter((incident) => {

    const severity = normalizeSeverity(
      incident.severity
    );

    const count = counts.get(severity) ?? 0;

    const isRecent =
      count < MAX_INCIDENTS_PER_SEVERITY;

    if (isRecent) {
      counts.set(severity, count + 1);
    }

    return (
      isRecent ||
      protectedIds.has(incident.id)
    );

  });

}


// ==========================================
// INITIAL STATE
// ==========================================

const initialState = {

  logs: [],

  incidents: [],

  notificationSeverities: new Map(),

  popupIds: [],

  pinnedIncidentId: null,

  connectionStatus: "disconnected",

  services: {},

  notificationLevels: [],

  preferencesLoaded: false,

};


// ==========================================
// REAL-TIME EVENT REDUCER
// ==========================================

function reducer(state, event) {

  switch (event.type) {


    // ======================================
    // CONNECTION STATUS
    // ======================================

    case "connection.changed":

      return {

        ...state,

        connectionStatus: event.data.status,

        services:
          event.data.status === "connected"
            ? state.services
            : {},

      };


    case "status.updated":

      return {

        ...state,

        services: {
          ...state.services,
          ...event.data,
        },

      };


    // ======================================
    // INCOMING LOG
    // ======================================

    case "log.received":

      if (
        state.logs.some(
          (log) => log.id === event.data.id
        )
      ) {
        return state;
      }

      return {

        ...state,

        logs: trimLogs([
          event.data,
          ...state.logs,
        ]),

      };


    // ======================================
    // ERROR DETECTED
    // ======================================

    case "error.detected": {

      // Prevent duplicate live incidents.
      // A restored notification must not block
      // the original live incident.

      if (
        state.incidents.some(
          (incident) =>
            incident.id === event.data.id
        )
      ) {
        return state;
      }


      const severity = normalizeSeverity(
        event.data.severity
      );


      const shouldNotify =
        state.notificationLevels.includes(
          severity
        );


      const showPopup =
        shouldNotify &&
        (
          severity === "high" ||
          severity === "critical"
        );


      const notificationSeverities =
        new Map(
          state.notificationSeverities
        );


      if (shouldNotify) {

        notificationSeverities.set(
          event.data.id,
          severity
        );

      }


      const popupIds = showPopup

        ? [
            event.data.id,
            ...state.popupIds.filter(
              (id) => id !== event.data.id
            ),
          ]

        : state.popupIds;


      const incidents = trimIncidents(

        [
          {
            ...event.data,
            status: "investigating",
          },

          ...state.incidents,
        ],

        popupIds,

        state.pinnedIncidentId

      );


      return {

        ...state,

        incidents,

        notificationSeverities,

        popupIds,

      };

    }


    // ======================================
    // INVESTIGATION COMPLETED
    // ======================================

    case "investigation.completed":

      return {

        ...state,

        incidents: state.incidents.map(
          (incident) =>

            incident.id === event.data.id

              ? {
                  ...incident,

                  status: "completed",

                  report: event.data.report,
                }

              : incident

        ),

      };


    // ======================================
    // INVESTIGATION FAILED
    // ======================================

    case "investigation.failed":

      return {

        ...state,

        incidents: state.incidents.map(
          (incident) =>

            incident.id === event.data.id

              ? {
                  ...incident,

                  status: "failed",

                  failureReason:
                    event.data.reason,
                }

              : incident

        ),

      };


    // ======================================
    // PROTECT OPEN INVESTIGATION
    // ======================================

    case "incident.pin": {

      const incident = event.data.incident;

      const pinnedIncidentId =
        incident?.id ?? null;

      let incidents = state.incidents;


      if (
        incident &&
        !incidents.some(
          (item) => item.id === incident.id
        )
      ) {

        incidents = [
          ...incidents,
          incident,
        ];

      }


      return {

        ...state,

        pinnedIncidentId,

        incidents: trimIncidents(
          incidents,
          state.popupIds,
          pinnedIncidentId
        ),

      };

    }


    // ======================================
    // AUTHENTICATED USER PREFERENCES
    // ======================================

    case "notification.preferences.loaded": {

      const levels =
        event.data.notificationLevels;

      const notificationLevels =
        SEVERITIES.filter(
          (level) => levels.includes(level)
        );


      // Remove pop-ups belonging to severities
      // that are no longer enabled.

      const popupIds = state.popupIds.filter(
        (id) => {

          const incident = state.incidents.find(
            (item) => item.id === id
          );

          return (
            incident &&
            notificationLevels.includes(
              normalizeSeverity(
                incident.severity
              )
            )
          );

        }
      );


      return {

        ...state,

        notificationLevels,

        preferencesLoaded: true,

        popupIds,

        incidents: trimIncidents(
          state.incidents,
          popupIds,
          state.pinnedIncidentId
        ),

      };

    }


    // ======================================
    // RESTORE PERSISTENT NOTIFICATIONS
    // ======================================

    case "notifications.restored": {

      const notificationSeverities =
        new Map();


      // Restore unread notifications
      // from the database.

      for (const item of event.data.items) {

        notificationSeverities.set(
          item.incidentId,
          normalizeSeverity(item.severity)
        );

      }


      // Preserve live notifications received
      // while the database request was running.

      for (const id of event.data.liveIds) {

        if (
          state.notificationSeverities.has(id)
        ) {

          notificationSeverities.set(
            id,
            state.notificationSeverities.get(id)
          );

        }

      }


      // Historical notifications must not
      // generate new global pop-ups.

      return {

        ...state,

        notificationSeverities,

      };

    }


    // ======================================
    // DISMISS GLOBAL POP-UP
    // ======================================

    case "notification.dismissed": {

      const popupIds =
        state.popupIds.filter(
          (id) => id !== event.data.id
        );


      return {

        ...state,

        popupIds,

        incidents: trimIncidents(
          state.incidents,
          popupIds,
          state.pinnedIncidentId
        ),

      };

    }


    // ======================================
    // MARK ONE NOTIFICATION AS READ
    // ======================================

    case "notification.read": {

      const notificationSeverities =
        new Map(
          state.notificationSeverities
        );

      notificationSeverities.delete(
        event.data.id
      );


      return {

        ...state,

        notificationSeverities,

      };

    }


    // ======================================
    // MARK MULTIPLE NOTIFICATIONS AS READ
    // ======================================

    case "notification.readMultiple": {

      const notificationSeverities =
        new Map(
          state.notificationSeverities
        );

      event.data.ids.forEach((id) => {

        notificationSeverities.delete(id);

      });


      return {

        ...state,

        notificationSeverities,

      };

    }


    // ======================================
    // MARK ALL NOTIFICATIONS AS READ
    // ======================================

    case "notification.readAll":

      return {

        ...state,

        notificationSeverities: new Map(),

      };


    default:

      return state;

  }

}


// ==========================================
// LIVE LOG HOOK
// ==========================================

export default function useLiveLogs(
  selectedIncident = null
) {

  const [state, receiveEvent] = useReducer(
    reducer,
    initialState
  );


  // ========================================
  // PREFERENCE STATE
  // ========================================

  const [preferencesError, setPreferencesError] =
    useState("");

  const [preferencesSaving, setPreferencesSaving] =
    useState(false);

  const [retryKey, setRetryKey] = useState(0);

  const savingRef = useRef(false);


  // ========================================
  // NOTIFICATION SYNCHRONIZATION STATE
  // ========================================

  const [
    notificationSyncError,
    setNotificationSyncError
  ] = useState("");

  const [
    notificationReadError,
    setNotificationReadError
  ] = useState("");

  const unreadSyncRef = useRef(null);

  const unreadRefreshRef = useRef(null);

  const pendingReadsRef = useRef(0);


  // ========================================
  // LOAD AUTHENTICATED USER PREFERENCES
  // ========================================

  useEffect(() => {

    let cancelled = false;


    async function loadUserPreferences() {

      setPreferencesError("");

      try {

        const result =
          await getUserPreferences();

        if (cancelled) return;


        if (
          !Array.isArray(
            result.notificationLevels
          )
        ) {

          throw new Error(
            "Invalid notification preferences response."
          );

        }


        receiveEvent({

          type: "notification.preferences.loaded",

          data: {
            notificationLevels:
              result.notificationLevels,
          },

        });

      } catch (error) {

        if (!cancelled) {

          setPreferencesError(error.message);

        }

      }

    }


    loadUserPreferences();


    return () => {

      cancelled = true;

    };

  }, [retryKey]);


  // ========================================
  // REAL-TIME AND PERSISTENT NOTIFICATIONS
  // ========================================

  useEffect(() => {

    if (!state.preferencesLoaded) return;

    let cancelled = false;


    // ======================================
    // RETRIEVE UNREAD NOTIFICATIONS
    // ======================================

    async function refreshUnread() {

      if (
        cancelled ||
        unreadSyncRef.current ||
        pendingReadsRef.current > 0
      ) {

        return;

      }


      const controller = new AbortController();


      const sync = {

        controller,

        liveIds: new Set(),

      };


      unreadSyncRef.current = sync;


      try {

        const result =
          await getUnreadNotifications(
            controller.signal
          );


        if (
          cancelled ||
          controller.signal.aborted
        ) {

          return;

        }


        if (!Array.isArray(result.items)) {

          throw new Error(
            "Invalid unread notifications response."
          );

        }


        receiveEvent({

          type: "notifications.restored",

          data: {

            items: result.items,

            liveIds: [...sync.liveIds],

          },

        });


        setNotificationSyncError("");

      } catch (error) {

        if (
          !cancelled &&
          !controller.signal.aborted
        ) {

          setNotificationSyncError(
            error.message
          );

        }

      } finally {

        if (unreadSyncRef.current === sync) {

          unreadSyncRef.current = null;

        }

      }

    }


    unreadRefreshRef.current =
      refreshUnread;


    // ======================================
    // AUTHENTICATED SSE CONNECTION
    // ======================================

    const disconnect = connectEventStream(

      (event) => {

        if (cancelled) return;


        if (event.type === "error.detected") {

          unreadSyncRef.current?.liveIds.add(
            event.data.id
          );

        }


        // Deliver incoming events immediately.
        // Never wait for database synchronization.

        receiveEvent(event);

      },


      (status) => {

        if (cancelled) return;


        receiveEvent({

          type: "connection.changed",

          data: { status },

        });


        // Reconcile unread notifications
        // after connecting or reconnecting.

        if (status === "connected") {

          unreadSyncRef.current?.controller.abort();

          unreadSyncRef.current = null;

          refreshUnread();

        }

      }

    );


    // Restore unread notifications after login.

    refreshUnread();


    // Reconcile database notification state
    // across devices periodically.

    const interval = setInterval(

      refreshUnread,

      NOTIFICATION_SYNC_INTERVAL

    );


    // ======================================
    // CONNECTION CLEANUP
    // ======================================

    return () => {

      cancelled = true;

      disconnect();

      clearInterval(interval);

      unreadSyncRef.current?.controller.abort();

      unreadSyncRef.current = null;

      unreadRefreshRef.current = null;

    };

  }, [state.preferencesLoaded]);


  // ========================================
  // PROTECT OPEN INVESTIGATION
  // ========================================

  useEffect(() => {

    receiveEvent({

      type: "incident.pin",

      data: {

        incident: selectedIncident,

      },

    });

  }, [selectedIncident]);


  // ========================================
  // SAVE AUTHENTICATED USER PREFERENCES
  // ========================================

  async function setNotificationLevel(
    severity,
    enabled
  ) {

    severity = normalizeSeverity(severity);


    if (
      !SEVERITIES.includes(severity) ||
      !state.preferencesLoaded ||
      savingRef.current
    ) {

      return false;

    }


    const levels = new Set(
      state.notificationLevels
    );


    if (enabled) {

      levels.add(severity);

    } else {

      levels.delete(severity);

    }


    const selected = SEVERITIES.filter(
      (level) => levels.has(level)
    );


    savingRef.current = true;

    setPreferencesSaving(true);

    setPreferencesError("");


    try {

      const result =
        await saveUserPreferences(
          selected
        );


      if (
        !Array.isArray(
          result.notificationLevels
        )
      ) {

        throw new Error(
          "Invalid notification preferences response."
        );

      }


      receiveEvent({

        type: "notification.preferences.loaded",

        data: {

          notificationLevels:
            result.notificationLevels,

        },

      });


      unreadRefreshRef.current?.();


      return true;

    } catch (error) {

      setPreferencesError(error.message);

      return false;

    } finally {

      savingRef.current = false;

      setPreferencesSaving(false);

    }

  }


  // ========================================
  // DISMISS GLOBAL POP-UP
  // ========================================

  function dismissNotification(id) {

    receiveEvent({

      type: "notification.dismissed",

      data: { id },

    });

  }


  // ========================================
  // PERSISTENT NOTIFICATION READ STATUS
  // ========================================

  async function persistRead(
    operation,
    event
  ) {

    pendingReadsRef.current += 1;


    // Cancel outdated unread requests so
    // they cannot restore notifications
    // that have just been marked as read.

    unreadSyncRef.current?.controller.abort();

    unreadSyncRef.current = null;


    setNotificationReadError("");


    try {

      await operation();


      // Only update the frontend after
      // the backend confirms the operation.

      receiveEvent(event);


      return true;

    } catch (error) {

      setNotificationReadError(
        error.message
      );

      return false;

    } finally {

      pendingReadsRef.current -= 1;


      // Refresh after all pending read
      // operations have completed.

      if (pendingReadsRef.current === 0) {

        unreadRefreshRef.current?.();

      }

    }

  }


  // ========================================
  // MARK SINGLE NOTIFICATION AS READ
  // ========================================

  function markAsRead(id) {

    return persistRead(

      () => markNotificationAsRead(id),

      {

        type: "notification.read",

        data: { id },

      }

    );

  }


  // ========================================
  // MARK MULTIPLE NOTIFICATIONS AS READ
  // ========================================

  function markNotificationsAsRead(ids) {

    const uniqueIds = [...new Set(ids)];


    if (uniqueIds.length === 0) {

      return Promise.resolve(true);

    }


    return persistRead(

      () => saveNotificationsAsRead(
        uniqueIds
      ),

      {

        type: "notification.readMultiple",

        data: {

          ids: uniqueIds,

        },

      }

    );

  }


  // ========================================
  // MARK ALL CURRENT NOTIFICATIONS AS READ
  // ========================================

  function markAllAsRead() {

    return markNotificationsAsRead(

      [...state.notificationSeverities.keys()]

    );

  }


  // ========================================
  // RETRY NOTIFICATION SYNCHRONIZATION
  // ========================================

  function retryNotifications() {

    setNotificationReadError("");

    unreadRefreshRef.current?.();

  }


  // ========================================
  // RETURN LIVE MONITORING STATE
  // ========================================

  return {

    ...state,


    // Unread notification identifiers.

    notifications: Array.from(
      state.notificationSeverities.keys()
    ),


    // Preference request state.

    preferencesError,

    preferencesSaving,

    retryPreferences: () => {

      setRetryKey(
        (previous) => previous + 1
      );

    },


    // Notification request state.

    notificationError:
      notificationReadError ||
      notificationSyncError,

    retryNotifications,


    // Existing monitoring controls.

    receiveEvent,

    setNotificationLevel,

    dismissNotification,

    markAsRead,

    markNotificationsAsRead,

    markAllAsRead,

  };

}