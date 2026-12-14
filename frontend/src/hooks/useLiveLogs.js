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

const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
];

const MAX_LOGS_PER_CATEGORY = 20;

const MAX_INCIDENTS_PER_SEVERITY = 50;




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

      if (
        state.incidents.some(
          (incident) =>
            incident.id === event.data.id
        ) ||
        state.notificationSeverities.has(
          event.data.id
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


      // Store unread notification metadata
      // independently from incident reports.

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
            ...state.popupIds,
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
    // CLIENT PREFERENCES
    // ======================================

   case "notification.preferences.loaded": {

  const levels = event.data.notificationLevels;

  return {

    ...state,

    notificationLevels: SEVERITIES.filter(
      (level) => levels.includes(level)
    ),

    preferencesLoaded: true,

  };

}
     // ======================================
    // DISMISS POP-UP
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
    // MARK NOTIFICATIONS AS READ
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

  const [preferencesError, setPreferencesError] =
    useState("");

  const [preferencesSaving, setPreferencesSaving] =
    useState(false);

  const [retryKey, setRetryKey] = useState(0);

  const savingRef = useRef(false);


  // ========================================
  // LOAD AUTHENTICATED USER PREFERENCES
  // ========================================

  useEffect(() => {

    let cancelled = false;

    async function loadUserPreferences() {

      setPreferencesError("");

      try {

        const result = await getUserPreferences();

        if (cancelled) return;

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
  // AUTHENTICATED REAL-TIME SSE CONNECTION
  // ========================================

  useEffect(() => {

    if (!state.preferencesLoaded) return;

    const disconnect = connectEventStream(

      receiveEvent,

      (status) => {

        receiveEvent({

          type: "connection.changed",

          data: { status },

        });

      }

    );

    return disconnect;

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

      const result = await saveUserPreferences(
        selected
      );

      receiveEvent({

        type: "notification.preferences.loaded",

        data: {
          notificationLevels:
            result.notificationLevels,
        },

      });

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
  // MARK NOTIFICATIONS AS READ
  // ========================================

  function markAsRead(id) {

    receiveEvent({

      type: "notification.read",

      data: { id },

    });

  }


  function markNotificationsAsRead(ids) {

    receiveEvent({

      type: "notification.readMultiple",

      data: { ids },

    });

  }


  function markAllAsRead() {

    receiveEvent({

      type: "notification.readAll",

    });

  }


  // ========================================
  // RETURN LIVE MONITORING STATE
  // ========================================

  return {

    ...state,

    notifications: Array.from(
      state.notificationSeverities.keys()
    ),

    preferencesError,

    preferencesSaving,

    retryPreferences: () => {
      setRetryKey((previous) => previous + 1);
    },

    receiveEvent,

    setNotificationLevel,

    dismissNotification,

    markAsRead,

    markNotificationsAsRead,

    markAllAsRead,

  };

}