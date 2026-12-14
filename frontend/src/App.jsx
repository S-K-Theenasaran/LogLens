import { useEffect, useState } from "react";

import Dashboard from "./Dashboard";

import Login from "./pages/Login";
import Register from "./pages/Register";

import {
    getCurrentUser,
    logout
} from "./services/authService";

import "./styles/auth.css";


function App() {

    const [user, setUser] = useState(null);

    const [checkingSession, setCheckingSession] =
        useState(true);

    const [sessionError, setSessionError] =
        useState("");

    const [sessionAttempt, setSessionAttempt] =
        useState(0);

    const [activeAuthPage, setActiveAuthPage] =
        useState("login");

    const [logoutPending, setLogoutPending] =
        useState(false);

    const [logoutError, setLogoutError] =
        useState("");


    // ==========================================
    // RESTORE EXISTING LOGIN SESSION
    // ==========================================

    useEffect(() => {

        let cancelled = false;

        async function checkSession() {

            try {

                const currentUser =
                    await getCurrentUser();

                if (!cancelled) {

                    setUser(currentUser);
                    setSessionError("");
                }

            } catch (error) {

                if (!cancelled) {

                    setUser(null);

                    if (error.status === 401) {

                        setSessionError("");

                    } else {

                        setSessionError(
                            "Unable to connect to the authentication service."
                        );
                    }
                }

            } finally {

                if (!cancelled) {
                    setCheckingSession(false);
                }
            }
        }

        checkSession();

        return () => {
            cancelled = true;
        };

    }, [sessionAttempt]);


    // ==========================================
    // LOGIN
    // ==========================================

    function handleLogin(authenticatedUser) {

        setUser(authenticatedUser);

        setSessionError("");
        setLogoutError("");

        setActiveAuthPage("login");
    }


    // ==========================================
    // LOGOUT
    // ==========================================

    async function handleLogout() {

        setLogoutPending(true);
        setLogoutError("");

        try {

            await logout();

            setUser(null);

            setActiveAuthPage("login");

        } catch (error) {

            setLogoutError(
                error.message || "Unable to sign out."
            );

        } finally {

            setLogoutPending(false);
        }
    }


    function retrySession() {

        setCheckingSession(true);
        setSessionError("");

        setSessionAttempt(
            (previous) => previous + 1
        );
    }


    // ==========================================
    // CHECKING SESSION
    // ==========================================

    if (checkingSession) {

        return (

            <div className="auth-page">

                <div className="auth-card">

                    <div
                        className="auth-brand"
                        role="status"
                    >

                        <h1>LogLens</h1>

                        <p>Checking your session...</p>

                    </div>

                </div>

            </div>
        );
    }


    // ==========================================
    // AUTHENTICATION CONNECTION ERROR
    // ==========================================

    if (sessionError) {

        return (

            <div className="auth-page">

                <div className="auth-card">

                    <div className="auth-brand">
                        <h1>LogLens</h1>
                    </div>

                    <div
                        className="auth-error"
                        role="alert"
                    >
                        {sessionError}
                    </div>

                    <button
                        className="auth-submit"
                        style={{ width: "100%" }}
                        onClick={retrySession}
                    >
                        Retry connection
                    </button>

                </div>

            </div>
        );
    }


    // ==========================================
    // UNAUTHENTICATED USER
    // ==========================================

    if (!user) {

        if (activeAuthPage === "register") {

            return (

                <Register
                    onLogin={() =>
                        setActiveAuthPage("login")
                    }
                />
            );
        }

        return (

            <Login

                onLogin={handleLogin}

                onRegister={() =>
                    setActiveAuthPage("register")
                }

            />
        );
    }


    // ==========================================
    // AUTHENTICATED DASHBOARD
    // ==========================================

    return (

        <Dashboard

            key={user.id}

            user={user}

            onLogout={handleLogout}

            logoutPending={logoutPending}

            logoutError={logoutError}

        />
    );
}


export default App;