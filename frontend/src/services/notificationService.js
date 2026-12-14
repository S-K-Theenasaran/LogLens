const API_URL = (
  import.meta.env.VITE_API_URL ||
  "http://localhost:8000"
).replace(/\/$/, "");


// ==========================================
// AUTHENTICATED NOTIFICATION REQUESTS
// ==========================================

async function request(endpoint, options = {}) {

  const response = await fetch(
    `${API_URL}/api/notifications${endpoint}`,
    {
      ...options,

      credentials: "include",

      headers: {
        "Content-Type": "application/json",
        ...options.headers,
      },
    }
  );

  const data = await response.json().catch(
    () => ({})
  );

  if (!response.ok) {

    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Notification request failed."
    );

    error.status = response.status;

    throw error;
  }

  return data;
}


// ==========================================
// RETRIEVE UNREAD NOTIFICATIONS
// ==========================================

export function getUnreadNotifications(signal) {

  return request("/unread", {
    method: "GET",
    signal,
  });

}


// ==========================================
// MARK SINGLE NOTIFICATION AS READ
// ==========================================

export function markNotificationAsRead(incidentId) {

  return request("/read", {

    method: "POST",

    body: JSON.stringify({
      incidentId,
    }),

  });

}


// ==========================================
// MARK MULTIPLE NOTIFICATIONS AS READ
// ==========================================

export async function markNotificationsAsRead(
  incidentIds
) {

  const uniqueIds = [...new Set(incidentIds)];

  let updatedCount = 0;

  // Respect the backend limit of 500 IDs per request.

  for (
    let index = 0;
    index < uniqueIds.length;
    index += 500
  ) {

    const result = await request(
      "/read-multiple",
      {
        method: "POST",

        body: JSON.stringify({
          incidentIds: uniqueIds.slice(
            index,
            index + 500
          ),
        }),
      }
    );

    updatedCount += result.updatedCount;

  }

  return {
    status: "success",
    updatedCount,
  };

}