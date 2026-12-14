import { useReducer, useEffect } from "react";

import {
  connectEventStream,
} from "../services/eventStream";


const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
];

const MAX_LOGS_PER_CATEGORY = 20;

const MAX_INCIDENTS_PER_SEVERITY = 50;

const PREFERENCES_KEY =
  "loglens.notification.preferences";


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
// LOAD CLIENT PREFERENCES
// ==========================================

function loadPreferences() {

  try {

    const saved = localStorage.getItem(
      PREFERENCES_KEY
    );

    if (saved !== null) {

      const parsed = JSON.parse(saved);

      if (Array.isArray(parsed)) {

        return SEVERITIES.filter(
          (level) => parsed.includes(level)
        );

      }

    }

  } catch {
    // Use defaults if loading fails.
  }

  return [...SEVERITIES];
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

  notificationLevels: SEVERITIES,

};


function initializeState(state) {

  return {

    ...state,

    notificationLevels: loadPreferences(),

  };

}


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

    case "notification.preferences.changed": {

      const {
        severity,
        enabled,
      } = event.data;


      if (!SEVERITIES.includes(severity)) {
        return state;
      }


      const levels = new Set(
        state.notificationLevels
      );


      if (enabled) {
        levels.add(severity);
      } else {
        levels.delete(severity);
      }


      return {

        ...state,

        notificationLevels:
          SEVERITIES.filter(
            (level) => levels.has(level)
          ),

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
    initialState,
    initializeState
  );


  // Maintain the real-time SSE connection.

  useEffect(() => {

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

  }, []);


  // Protect the currently opened investigation.

  useEffect(() => {

    receiveEvent({

      type: "incident.pin",

      data: {
        incident: selectedIncident,
      },

    });

  }, [selectedIncident]);


  // Save client notification preferences.

  useEffect(() => {

    try {

      localStorage.setItem(

        PREFERENCES_KEY,

        JSON.stringify(
          state.notificationLevels
        )

      );

    } catch {
      // Keep preferences for this session.
    }

  }, [state.notificationLevels]);


  function setNotificationLevel(
    severity,
    enabled
  ) {

    receiveEvent({

      type: "notification.preferences.changed",

      data: {

        severity: severity.toLowerCase(),

        enabled,

      },

    });

  }


  function dismissNotification(id) {

    receiveEvent({

      type: "notification.dismissed",

      data: { id },

    });

  }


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


  return {

    ...state,

    notifications: Array.from(
      state.notificationSeverities.keys()
    ),

    receiveEvent,

    setNotificationLevel,

    dismissNotification,

    markAsRead,

    markNotificationsAsRead,

    markAllAsRead,

  };

}