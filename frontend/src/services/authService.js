const API_URL = (
    import.meta.env.VITE_API_URL ||
    "http://localhost:8000"
).replace(/\/$/, "");


async function request(endpoint, options = {}) {

    const response = await fetch(
        `${API_URL}/api/users${endpoint}`,
        {
            ...options,

            credentials: "include",

            headers: {
                "Content-Type": "application/json",
                ...options.headers
            }
        }
    );

    const data = await response.json().catch(
        () => ({})
    );

    if (!response.ok) {

        const message =
            typeof data.detail === "string"
                ? data.detail
                : "Authentication request failed.";

        const error = new Error(message);

        error.status = response.status;

        throw error;
    }

    return data;
}


export function register(fullName, email, password) {

    return request("/register", {

        method: "POST",

        body: JSON.stringify({
            full_name: fullName,
            email,
            password
        })
    });
}


export function login(email, password) {

    return request("/login", {

        method: "POST",

        body: JSON.stringify({
            email,
            password
        })
    });
}


export function getCurrentUser() {

    return request("/me", {
        method: "GET"
    });
}


export function logout() {

    return request("/logout", {
        method: "POST"
    });
}
export async function getUserPreferences() {
  return request("/preferences", {
    method: "GET",
  });
}

export async function saveUserPreferences(notificationLevels) {
  return request("/preferences", {
    method: "POST",
    body: JSON.stringify({
      notificationLevels,
    }),
  });
}