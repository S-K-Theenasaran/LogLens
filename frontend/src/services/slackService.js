const API_URL = (import.meta.env.VITE_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");


// ==========================================
// AUTHENTICATED SLACK REQUESTS
// ==========================================

async function request(endpoint, options = {}) {

  const response = await fetch(

    `${API_URL}/api/slack${endpoint}`,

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

        : "Slack request failed. Check your input and try again."

    );

    error.status = response.status;

    throw error;

  }


  return data;

}


// ==========================================
// RETRIEVE SLACK PREFERENCES
// ==========================================

export function getSlackPreferences(signal) {

  return request("/preferences", {

    method: "GET",

    signal,

  });

}


// ==========================================
// SAVE SLACK PREFERENCES
// ==========================================

export function saveSlackPreferences(
  slackEnabled,
  notificationLevels
) {

  return request("/preferences", {

    method: "POST",

    body: JSON.stringify({

      slackEnabled,

      notificationLevels: [
        ...new Set(notificationLevels)
      ],

    }),

  });

}


// ==========================================
// REQUEST VERIFICATION CODE
// ==========================================

export function startSlackLink(slackUserId) {

  return request("/link/start", {

    method: "POST",

    body: JSON.stringify({

      slackUserId: slackUserId.trim(),

    }),

  });

}


// ==========================================
// VERIFY SLACK ACCOUNT
// ==========================================

export function verifySlackLink(
  challengeId,
  code
) {

  return request("/link/verify", {

    method: "POST",

    body: JSON.stringify({

      challengeId,

      code: String(code).trim(),

    }),

  });

}


// ==========================================
// DISCONNECT SLACK ACCOUNT
// ==========================================

export function unlinkSlackAccount() {

  return request("/link/unlink", {

    method: "POST",

  });

}