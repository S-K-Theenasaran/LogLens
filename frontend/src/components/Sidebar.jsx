import { Plug as ApplicationPlug } from "lucide-react";
import {
  Activity,
  Radio,
  Bell,
  Layers,
  BarChart3,
  FileText,
  Database,
} from "lucide-react";

const navigation = [
  { name: "Connect Application", icon: ApplicationPlug },
  { name: "Live Activity", icon: Radio },
  { name: "Alerts", icon: Bell },
  { name: "Incidents", icon: Layers },
  { name: "Error Patterns", icon: BarChart3 },
  { name: "Sample Errors", icon: FileText },
  { name: "RabbitMQ Streams", icon: Database },
];

export default function Sidebar({
  activePage,
  setActivePage,
  notificationCount = 0,
  connectionStatus = "disconnected",
  services = {},
  applications = [],
  monitoringSettings,
  onMonitoringChange,
}) {
  const connected =
    connectionStatus === "connected";

  const localReady =
    services.localAI === "ready";

  const apiReady =
    services.aiAPI === "connected";

  const monitoring =
    connected &&
    localReady &&
    services.rabbitmq === "connected";

  function update(field, value) {
    onMonitoringChange((previous) => ({
      ...previous,
      [field]: value,
    }));
  }

  return (
    <aside className="sidebar">

      <div className="brand">

        <div className="brand-icon">
          <Activity size={24} />
        </div>

        <div className="brand-text">
          <h2>LogLens</h2>
          <p>Smart Log Monitor</p>
        </div>

        <span className={`connection-badge ${
          connected ? "connected" : ""
        }`}>
          {connected ? "Live" : "Offline"}
        </span>

      </div>

      <div className="sidebar-section">

        <h3>WORKSPACE</h3>

        <nav>

          {navigation.map(({ name, icon: Icon }) => (
            <button
              key={name}
              type="button"
              className={`nav-item ${
                activePage === name ? "active" : ""
              }`}
              onClick={() => setActivePage(name)}
            >
              <Icon size={18} />
              <span>{name}</span>

              {name === "Alerts" &&
                notificationCount > 0 && (
                  <span className="notification-count">
                    {notificationCount}
                  </span>
                )}
            </button>
          ))}

        </nav>

      </div>

      <div className="sidebar-section">

        <h3>MONITORING SETTINGS</h3>

        <label htmlFor="app-service">
          App or service
        </label>

        <select
          id="app-service"
          value={monitoringSettings.application}
          onChange={(event) =>
            update("application", event.target.value)
          }
        >
          <option value="">
            All connected apps
          </option>

          {applications.map((app) => (
            <option key={app} value={app}>
              {app}
            </option>
          ))}

        </select>

        <label htmlFor="alert-sensitivity">
          Alert sensitivity
        </label>

        <select
          id="alert-sensitivity"
          value={monitoringSettings.sensitivity}
          onChange={(event) =>
            update("sensitivity", event.target.value)
          }
        >

          <option value="sensitive">
            Sensitive
          </option>

          <option value="balanced">
            Balanced (Recommended)
          </option>

          <option value="conservative">
            Conservative
          </option>

        </select>

        <label>Check interval</label>

        <div
          className="ll-interval-group"
          role="group"
          aria-label="Alert grouping interval"
        >

          {[1, 5, 15].map((interval) => (
            <button
              key={interval}
              type="button"
              aria-pressed={
                monitoringSettings.interval === interval
              }
              className={
                monitoringSettings.interval === interval
                  ? "active"
                  : ""
              }
              onClick={() =>
                update("interval", interval)
              }
            >
              {interval}m
            </button>
          ))}

        </div>

        <small className="ll-settings-help">
          Dashboard view settings.
          Detection continues in real time.
        </small>

      </div>

      <div className="sidebar-footer">

        <div className="status-row">

          <span className={`status-dot ${
            monitoring ? "connected" : ""
          }`} />

          {monitoring
            ? "Monitoring active"
            : "Monitoring unavailable"}

        </div>

        <p>
          {localReady && apiReady
            ? "Local analyser + AI ready"
            : localReady
              ? "Local analyser ready ? AI unavailable"
              : "Local analyser unavailable"}
        </p>

      </div>

    </aside>
  );
}
