import { useState } from "react";

import {
    ScanSearch,
    Mail,
    Lock,
    Eye,
    EyeOff,
    ShieldCheck,
    LogIn
} from "lucide-react";

import { login } from "../services/authService";

import "../styles/auth.css";


export default function Login({
    onLogin,
    onRegister
}) {

    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");

    const [showPassword, setShowPassword] =
        useState(false);

    const [loading, setLoading] = useState(false);
    const [error, setError] = useState("");


    async function handleSubmit(event) {

        event.preventDefault();

        setError("");
        setLoading(true);

        try {

            const result = await login(
                email.trim(),
                password
            );

            onLogin(result.user);

        } catch (err) {

            setError(
                err.message || "Unable to sign in."
            );

        } finally {

            setLoading(false);
        }
    }


    return (

        <div className="auth-page">

            <div className="auth-card">

                <div className="auth-brand">

                    <div className="auth-logo">
                        <ScanSearch size={30} />
                    </div>

                    <h1>LogLens</h1>

                    <p>
                        Intelligent application monitoring
                    </p>

                </div>

                <div className="auth-heading">

                    <h2>Welcome back</h2>

                    <p>Sign in to your dashboard</p>

                </div>

                <form
                    className="auth-form"
                    onSubmit={handleSubmit}
                >

                    {error && (
                        <div className="auth-error" role="alert">
                            {error}
                        </div>
                    )}

                    <label htmlFor="login-email">
                        Email address
                    </label>

                    <div className="auth-input">

                        <Mail size={18} />

                        <input
                            id="login-email"
                            type="email"
                            placeholder="Enter your email"
                            value={email}
                            autoComplete="email"
                            onChange={(e) =>
                                setEmail(e.target.value)
                            }
                            required
                        />

                    </div>

                    <label htmlFor="login-password">
                        Password
                    </label>

                    <div className="auth-input">

                        <Lock size={18} />

                        <input
                            id="login-password"
                            type={
                                showPassword
                                    ? "text"
                                    : "password"
                            }
                            placeholder="Enter your password"
                            value={password}
                            autoComplete="current-password"
                            onChange={(e) =>
                                setPassword(e.target.value)
                            }
                            required
                        />

                        <button
                            type="button"
                            className="auth-password-toggle"
                            aria-label={
                                showPassword
                                    ? "Hide password"
                                    : "Show password"
                            }
                            onClick={() =>
                                setShowPassword(!showPassword)
                            }
                        >
                            {showPassword
                                ? <EyeOff size={18} />
                                : <Eye size={18} />
                            }
                        </button>

                    </div>

                    <button
                        type="submit"
                        className="auth-submit"
                        disabled={loading}
                    >

                        <LogIn size={18} />

                        {loading
                            ? "Signing in..."
                            : "Sign in"
                        }

                    </button>

                </form>

                <div className="auth-switch">

                    Don't have an account?

                    <button
                        type="button"
                        onClick={onRegister}
                    >
                        Create account
                    </button>

                </div>

                <div className="auth-footer">

                    <ShieldCheck size={16} />

                    Secure application monitoring

                </div>

            </div>

        </div>
    );
}