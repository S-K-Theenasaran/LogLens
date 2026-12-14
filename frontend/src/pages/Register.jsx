import { useState } from "react";

import {
    ScanSearch,
    User,
    Mail,
    Lock,
    Eye,
    EyeOff,
    ShieldCheck,
    UserPlus
} from "lucide-react";

import { register } from "../services/authService";

import "../styles/auth.css";


export default function Register({ onLogin }) {

    const [fullName, setFullName] = useState("");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");

    const [confirmPassword, setConfirmPassword] =
        useState("");

    const [showPassword, setShowPassword] =
        useState(false);

    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");
    const [loading, setLoading] = useState(false);


    async function handleSubmit(event) {

        event.preventDefault();

        setError("");
        setSuccess("");

        if (fullName.trim().length < 2) {

            setError("Please enter your full name.");
            return;
        }

        if (password.length < 12) {

            setError(
                "Password must contain at least 12 characters."
            );

            return;
        }

        if (password !== confirmPassword) {

            setError("Passwords do not match.");
            return;
        }

        setLoading(true);

        try {

            await register(
                fullName.trim(),
                email.trim(),
                password
            );

            setSuccess(
                "Account created successfully. You can now sign in."
            );

            setPassword("");
            setConfirmPassword("");

        } catch (err) {

            setError(
                err.message || "Registration failed."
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

                    <h2>Create your account</h2>

                    <p>
                        Get started with LogLens
                    </p>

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

                    {success && (
                        <div className="auth-success" role="status">
                            {success}
                        </div>
                    )}

                    <label htmlFor="register-name">
                        Full name
                    </label>

                    <div className="auth-input">

                        <User size={18} />

                        <input
                            id="register-name"
                            type="text"
                            placeholder="Enter your full name"
                            value={fullName}
                            autoComplete="name"
                            maxLength={150}
                            onChange={(e) =>
                                setFullName(e.target.value)
                            }
                            required
                        />

                    </div>

                    <label htmlFor="register-email">
                        Email address
                    </label>

                    <div className="auth-input">

                        <Mail size={18} />

                        <input
                            id="register-email"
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

                    <label htmlFor="register-password">
                        Password
                    </label>

                    <div className="auth-input">

                        <Lock size={18} />

                        <input
                            id="register-password"
                            type={
                                showPassword
                                    ? "text"
                                    : "password"
                            }
                            placeholder="Minimum 12 characters"
                            value={password}
                            minLength={12}
                            maxLength={128}
                            autoComplete="new-password"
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
                                    ? "Hide passwords"
                                    : "Show passwords"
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

                    <label htmlFor="confirm-password">
                        Confirm password
                    </label>

                    <div className="auth-input">

                        <Lock size={18} />

                        <input
                            id="confirm-password"
                            type={
                                showPassword
                                    ? "text"
                                    : "password"
                            }
                            placeholder="Re-enter your password"
                            value={confirmPassword}
                            autoComplete="new-password"
                            onChange={(e) =>
                                setConfirmPassword(
                                    e.target.value
                                )
                            }
                            required
                        />

                    </div>

                    <button
                        type="submit"
                        className="auth-submit"
                        disabled={loading || Boolean(success)}
                    >

                        <UserPlus size={18} />

                        {loading
                            ? "Creating account..."
                            : "Create account"
                        }

                    </button>

                </form>

                <div className="auth-switch">

                    Already have an account?

                    <button
                        type="button"
                        onClick={onLogin}
                    >
                        Sign in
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