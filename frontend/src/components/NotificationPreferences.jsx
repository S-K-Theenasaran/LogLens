import { useState, useId } from "react";

import {
  SlidersHorizontal,
  ChevronDown,
  ChevronUp,
  Check,
  Plus,
  X,
  ShieldCheck,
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
  selectedLevels,
  onChange,
}) {

  const [expanded, setExpanded] =
    useState(false);

  const panelId = useId();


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

              {selectedLevels.length} of 4 enabled

            </span>

          </div>

          <p className="preferences-help">

            Changes apply immediately.
            High and Critical notifications
            also generate pop-ups when enabled.

          </p>

        </section>

      )}

    </div>
  );
}