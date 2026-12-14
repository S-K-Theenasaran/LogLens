import { useState, useId } from "react";

import {
  SlidersHorizontal,
  ChevronDown,
  ChevronUp,
  Check,
  Plus,
  X,
  ShieldCheck,
  LoaderCircle,
  AlertCircle,
} from "lucide-react";


const levels = [
  {
    value: "critical",
    label: "Critical",
    color: "#dc2626",
    background: "#fef2f2",
  },
  {
    value: "high",
    label: "High",
    color: "#ea580c",
    background: "#fff7ed",
  },
  {
    value: "medium",
    label: "Medium",
    color: "#a16207",
    background: "#fefce8",
  },
  {
    value: "low",
    label: "Low",
    color: "#2563eb",
    background: "#eff6ff",
  },
];


export default function NotificationPreferences({
  selectedLevels = [],
  onChange,
  loaded = false,
  saving = false,
  error = "",
  onRetry,
}) {

  const [expanded, setExpanded] =
    useState(false);

  const panelId = useId();

  const disabled = !loaded || saving;


  return (
    <div className="compact-preferences">

      {/* Preferences toggle */}

      <div className="preferences-header">

        <button
          type="button"
          className={`preferences-trigger ${
            expanded ? "is-expanded" : ""
          }`}
          aria-expanded={expanded}
          aria-controls={panelId}
          onClick={() =>
            setExpanded((previous) => !previous)
          }
        >

          <SlidersHorizontal size={16} />

          <span>Preferences</span>

          {saving && <LoaderCircle size={15} />}

          {expanded
            ? <ChevronUp size={15} />
            : <ChevronDown size={15} />
          }

        </button>

      </div>


      {/* Expandable preferences panel */}

      {expanded && (

        <section
          id={panelId}
          className="preferences-panel"
          aria-label="Notification preferences"
          aria-busy={!loaded && !error || saving}
        >

          <div className="preferences-panel-header">

            <div>

              <h3>Notify me about</h3>

              <p>
                Select which severity levels
                generate notifications.
              </p>

            </div>

            <button
              type="button"
              className="preferences-close"
              aria-label="Close preferences"
              onClick={() => setExpanded(false)}
            >
              <X size={18} />
            </button>

          </div>


          {/* Loading state */}

          {!loaded && !error && (

            <p role="status">
              Loading your saved preferences...
            </p>

          )}


          {/* Request failure */}

          {error && (

            <div role="alert">

              <p style={{ color: "#dc2626" }}>

                <AlertCircle size={15} />

                {" "}{error}

              </p>

              <button
                type="button"
                onClick={onRetry}
                disabled={saving}
              >
                Reload preferences
              </button>

            </div>

          )}


          {/* Severity selection chips */}

          <div className="severity-options">

            {levels.map((level) => {

              const isSelected =
                selectedLevels.includes(
                  level.value
                );

              return (

                <button
                  type="button"
                  key={level.value}

                  disabled={disabled}

                  aria-pressed={isSelected}

                  className={`severity-option ${
                    isSelected
                      ? "is-selected"
                      : ""
                  }`}

                  style={{
                    "--severity-color":
                      level.color,

                    "--severity-background":
                      level.background,

                    opacity: disabled ? 0.6 : 1,

                    cursor: disabled
                      ? "not-allowed"
                      : "pointer",
                  }}

                  onClick={() =>
                    onChange(
                      level.value,
                      !isSelected
                    )
                  }
                >

                  {isSelected
                    ? <Check size={15} />
                    : <Plus size={15} />
                  }

                  <span>{level.label}</span>

                </button>

              );
            })}

          </div>


          {/* Preferences information */}

          <div className="preferences-footer">

            <div className="preferences-security">

              <ShieldCheck size={17} />

              <span>
                All errors remain monitored
                and stored.
              </span>

            </div>

            <span className="preferences-count">

              {loaded
                ? `${selectedLevels.length} of 4 enabled`
                : "Not loaded"}

            </span>

          </div>


          {/* Saving status */}

          {saving && (

            <p
              className="preferences-help"
              role="status"
            >

              Saving your preferences...

            </p>

          )}


          {loaded && !saving && !error && (

            <p className="preferences-help">

              Preferences are saved to your account.
              High and Critical notifications
              also generate pop-ups when enabled.

            </p>

          )}

        </section>

      )}

    </div>
  );
}