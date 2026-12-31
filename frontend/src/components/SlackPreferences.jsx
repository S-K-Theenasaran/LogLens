import {
  useEffect,
  useRef,
  useState,
} from "react";

import {
  Bell,
  CheckCircle2,
  Link2,
  Unlink,
  ShieldCheck,
  MessageSquare,
} from "lucide-react";

import {
  getSlackPreferences,
  saveSlackPreferences,
  startSlackLink,
  verifySlackLink,
  unlinkSlackAccount,
} from "../services/slackService";

import "../styles/slack-preferences.css";


const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
];

const DEFAULT_LEVELS = [
  "critical",
  "high",
];


// ==========================================
// SLACK PREFERENCES COMPONENT
// ==========================================

export default function SlackPreferences() {

  const [preferences, setPreferences] =
    useState(null);

  const [enabled, setEnabled] =
    useState(false);

  const [levels, setLevels] =
    useState(DEFAULT_LEVELS);

  const [memberId, setMemberId] =
    useState("");

  const [challenge, setChallenge] =
    useState(null);

  const [code, setCode] =
    useState("");

  const [busy, setBusy] =
    useState(false);

  const [loading, setLoading] =
    useState(true);

  const [error, setError] =
    useState("");

  const [success, setSuccess] =
    useState("");

  const [retryKey, setRetryKey] =
    useState(0);

  const [now, setNow] =
    useState(Date.now());

  const busyRef = useRef(false);

  const mountedRef = useRef(false);


  // ========================================
  // COMPONENT LIFECYCLE
  // ========================================

  useEffect(() => {

    mountedRef.current = true;

    return () => {

      mountedRef.current = false;

    };

  }, []);


  // ========================================
  // APPLY SERVER PREFERENCES
  // ========================================

  function applyPreferences(data) {

    setPreferences(data);

    setEnabled(
      Boolean(data.slackEnabled)
    );

    setLevels(

      SEVERITIES.filter(

        (severity) =>
          data.notificationLevels.includes(
            severity
          )

      )

    );

  }


  // ========================================
  // LOAD SAVED PREFERENCES
  // ========================================

  useEffect(() => {

    const controller =
      new AbortController();

    async function loadPreferences() {

      setLoading(true);

      setError("");

      try {

        const data =
          await getSlackPreferences(
            controller.signal
          );

        if (controller.signal.aborted) {
          return;
        }

        applyPreferences(data);

      } catch (error) {

        if (!controller.signal.aborted) {

          setError(error.message);

        }

      } finally {

        if (!controller.signal.aborted) {

          setLoading(false);

        }

      }

    }

    loadPreferences();

    return () => controller.abort();

  }, [retryKey]);


  // ========================================
  // VERIFICATION COUNTDOWN
  // ========================================

  useEffect(() => {

    if (!challenge) return;

    const timer = setInterval(() => {

      setNow(Date.now());

    }, 1000);

    return () => clearInterval(timer);

  }, [challenge]);


  const expiresIn = challenge

    ? Math.max(

        0,

        Math.ceil(
          challenge.expiresAt -
          now / 1000
        )

      )

    : 0;


  const resendIn = challenge

    ? Math.max(

        0,

        Math.ceil(
          (challenge.resendAt - now) /
          1000
        )

      )

    : 0;


  // ========================================
  // PROTECT AGAINST REPEATED REQUESTS
  // ========================================

  async function execute(operation) {

    if (busyRef.current) {
      return;
    }

    busyRef.current = true;

    setBusy(true);

    setError("");

    setSuccess("");

    try {

      await operation();

    } catch (error) {

      if (mountedRef.current) {

        setError(error.message);

      }

    } finally {

      busyRef.current = false;

      if (mountedRef.current) {

        setBusy(false);

      }

    }

  }


  // ========================================
  // REQUEST SLACK VERIFICATION CODE
  // ========================================

  function requestVerification() {

    const id = memberId.trim();

    if (!/^[UW][A-Z0-9]{4,99}$/.test(id)) {

      setError(
        "Enter a valid Slack member ID."
      );

      return;

    }

    execute(async () => {

      const result = await startSlackLink(id);

      if (!mountedRef.current) return;

      const currentTime = Date.now();

      setChallenge({

        ...result,

        resendAt:
          currentTime +
          result.resendAfter * 1000,

      });

      setNow(currentTime);

      setCode("");

      setSuccess(
        "Verification code sent to Slack."
      );

    });

  }


  // ========================================
  // VERIFY ACCOUNT OWNERSHIP
  // ========================================

  function verifyAccount(event) {

    event.preventDefault();

    if (!challenge || expiresIn === 0) {

      setError(
        "Your verification code has expired."
      );

      return;

    }

    if (!/^[0-9]{8}$/.test(code)) {

      setError(
        "Enter the eight-digit verification code."
      );

      return;

    }

    execute(async () => {

      const result = await verifySlackLink(

        challenge.challengeId,

        code,

      );

      if (!mountedRef.current) return;

      applyPreferences(
        result.preferences
      );

      setChallenge(null);

      setCode("");

      setMemberId("");

      setSuccess(
        "Slack account linked successfully."
      );

    });

  }


  // ========================================
  // SELECT SEVERITY LEVEL
  // ========================================

  function toggleSeverity(severity) {

    setLevels((previous) => {

      if (previous.includes(severity)) {

        return previous.filter(

          (level) => level !== severity

        );

      }

      return SEVERITIES.filter(

        (level) =>

          level === severity ||

          previous.includes(level)

      );

    });

    setSuccess("");

  }


  // ========================================
  // SAVE SLACK PREFERENCES
  // ========================================

  function savePreferences() {

    execute(async () => {

      const result =
        await saveSlackPreferences(

          enabled,

          levels,

        );

      if (!mountedRef.current) return;

      applyPreferences(result);

      setSuccess(
        "Slack preferences saved successfully."
      );

    });

  }


  // ========================================
  // DISCONNECT SLACK ACCOUNT
  // ========================================

  function disconnectAccount() {

    const confirmed = window.confirm(

      "Disconnect your Slack account? " +

      "Slack notifications will stop, but " +

      "your LogLens notifications will remain unaffected."

    );

    if (!confirmed) return;

    execute(async () => {

      const result =
        await unlinkSlackAccount();

      if (!mountedRef.current) return;

      applyPreferences(
        result.preferences
      );

      setChallenge(null);

      setCode("");

      setMemberId("");

      setSuccess(
        "Slack account disconnected."
      );

    });

  }


  // ========================================
  // UNSAVED PREFERENCES
  // ========================================

  const hasChanges = Boolean(

    preferences && (

      enabled !== preferences.slackEnabled ||

      SEVERITIES.some(

        (severity) =>

          levels.includes(severity) !==

          preferences.notificationLevels.includes(
            severity
          )

      )

    )

  );


  // ========================================
  // RENDER COMPONENT
  // ========================================

  return (

    <div className="slack-preferences">

      <div className="slack-preferences-header">

        <MessageSquare size={22} />

        <div>

          <h3>Slack Notifications</h3>

          <p>
            Receive personalized error alerts
            through Slack.
          </p>

        </div>

      </div>


      {error && (

        <div
          className="slack-message slack-error"
          role="alert"
        >

          {error}

        </div>

      )}


      {success && (

        <div
          className="slack-message slack-success"
          role="status"
        >

          <CheckCircle2 size={16} />

          {success}

        </div>

      )}


      {loading ? (

        <p>Loading Slack preferences...</p>

      ) : !preferences ? (

        <button

          className="secondary-button"

          onClick={() =>
            setRetryKey(
              (previous) => previous + 1
            )
          }

        >

          Retry

        </button>

      ) : (

        <>

          {/* ACCOUNT CONNECTION */}

          <div className="slack-account-section">

            <div className="slack-account-status">

              {preferences.linked ? (

                <CheckCircle2
                  size={22}
                  className="slack-connected-icon"
                />

              ) : (

                <Link2 size={22} />

              )}

              <div>

                <strong>

                  {preferences.linked

                    ? "Slack account connected"

                    : "Connect your Slack account"}

                </strong>

                <p>

                  {preferences.linked

                    ? `Member ID: ${preferences.slackUserId}`

                    : "Verify your Slack account to receive notifications."}

                </p>

              </div>

            </div>


            {preferences.linked && (

              <button

                type="button"

                className="slack-disconnect-button"

                disabled={busy}

                onClick={disconnectAccount}

              >

                <Unlink size={15} />

                Disconnect

              </button>

            )}

          </div>


          {/* ACCOUNT LINKING */}

          {!preferences.linked && (

            <div className="slack-link-form">

              {!challenge ? (

                <>

                  <label htmlFor="slack-member-id">

                    Slack member ID

                  </label>

                  <input

                    id="slack-member-id"

                    type="text"

                    placeholder="U0123456789"

                    value={memberId}

                    disabled={busy}

                    onChange={(event) =>
                      setMemberId(
                        event.target.value
                      )
                    }

                  />

                  <p className="slack-help-text">

                    Open your Slack profile, select
                    the three-dot menu, and copy
                    your member ID.

                  </p>

                  <button

                    type="button"

                    className="primary-button"

                    disabled={
                      busy || !memberId.trim()
                    }

                    onClick={requestVerification}

                  >

                    <ShieldCheck size={16} />

                    {busy

                      ? "Sending..."

                      : "Send verification code"}

                  </button>

                </>

              ) : (

                <form onSubmit={verifyAccount}>

                  <label htmlFor="slack-code">

                    Verification code

                  </label>

                  <input

                    id="slack-code"

                    type="text"

                    inputMode="numeric"

                    autoComplete="one-time-code"

                    placeholder="00000000"

                    maxLength={8}

                    value={code}

                    disabled={busy}

                    onChange={(event) =>

                      setCode(

                        event.target.value

                          .replace(/\D/g, "")

                          .slice(0, 8)

                      )

                    }

                  />

                  <p className="slack-help-text">

                    {expiresIn > 0

                      ? `Code expires in ${Math.floor(expiresIn / 60)}:${String(expiresIn % 60).padStart(2, "0")}`

                      : "Verification code expired."}

                  </p>

                  <div className="slack-form-actions">

                    <button

                      type="submit"

                      className="primary-button"

                      disabled={

                        busy ||

                        code.length !== 8 ||

                        expiresIn === 0

                      }

                    >

                      Verify account

                    </button>

                    <button

                      type="button"

                      className="secondary-button"

                      disabled={
                        busy || resendIn > 0
                      }

                      onClick={requestVerification}

                    >

                      {resendIn > 0

                        ? `Resend in ${resendIn}s`

                        : "Resend code"}

                    </button>

                    <button

                      type="button"

                      className="secondary-button"

                      disabled={busy}

                      onClick={() => {

                        setChallenge(null);

                        setCode("");

                        setError("");

                        setSuccess("");

                      }}

                    >

                      Change member ID

                    </button>

                  </div>

                </form>

              )}

            </div>

          )}


          {/* SLACK DELIVERY TOGGLE */}

          <div className="slack-delivery-toggle">

            <div>

              <strong>
                Enable Slack notifications
              </strong>

              <p>

                Receive alerts independently of
                your LogLens dashboard preferences.

              </p>

            </div>

            <label className="slack-switch">

              <input

                type="checkbox"

                aria-label="Enable Slack notifications"

                checked={enabled}

                disabled={
                  busy || !preferences.linked
                }

                onChange={(event) => {

                  setEnabled(
                    event.target.checked
                  );

                  setSuccess("");

                }}

              />

              <span className="slack-slider" />

            </label>

          </div>


          {/* FOUR SEVERITY LEVELS */}

          <div className="slack-severity-section">

            <div className="slack-severity-heading">

              <Bell size={18} />

              <strong>
                Notification severity levels
              </strong>

            </div>

            <div className="slack-severity-grid">

              {SEVERITIES.map((severity) => (

                <button

                  key={severity}

                  type="button"

                  disabled={busy}

                  aria-pressed={
                    levels.includes(severity)
                  }

                  className={

                    `slack-severity-option ${severity} ` +

                    (
                      levels.includes(severity)

                        ? "selected"

                        : ""
                    )

                  }

                  onClick={() =>
                    toggleSeverity(severity)
                  }

                >

                  <span>

                    {severity.charAt(0).toUpperCase() +

                      severity.slice(1)}

                  </span>

                  {levels.includes(severity) && (

                    <CheckCircle2 size={16} />

                  )}

                </button>

              ))}

            </div>

            <div className="slack-form-actions">

              <button

                type="button"

                className="secondary-button"

                disabled={busy}

                onClick={() => {

                  setLevels([...SEVERITIES]);

                  setSuccess("");

                }}

              >

                Select all

              </button>

              <button

                type="button"

                className="secondary-button"

                disabled={busy}

                onClick={() => {

                  setLevels([]);

                  setSuccess("");

                }}

              >

                Clear all

              </button>

            </div>

          </div>


          {/* SAVE PREFERENCES */}

          <div className="slack-preferences-footer">

            <p>

              {enabled && preferences.linked

                ? `${levels.length} of 4 severity levels selected`

                : "Slack delivery disabled"}

              {hasChanges && " — Unsaved changes"}

            </p>

            <button

              type="button"

              className="primary-button"

              disabled={busy || !hasChanges}

              onClick={savePreferences}

            >

              {busy

                ? "Please wait..."

                : "Save Slack preferences"}

            </button>

          </div>

        </>

      )}

    </div>

  );

}