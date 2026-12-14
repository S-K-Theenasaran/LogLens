import {
  Activity,
  Radio,
  Bell,
  Layers,
  BarChart3,
  FileText,
  Database,
  Zap,
} from "lucide-react";

const navigation = [
  { name: "Live Activity", icon: Radio },
  { name: "Alerts", icon: Bell },
  { name: "Incidents", icon: Layers },
  { name: "Error Patterns", icon: BarChart3 },
  { name: "Sample Errors", icon: FileText },
  { name: "RabbitMQ Streams", icon: Database },
];

function Sidebar({
  activePage,
  setActivePage,
  notificationCount = 0,
  connectionStatus = "disconnected",
}) {
  const isConnected =
    connectionStatus === "connected";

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

        {/* Dynamic backend connection badge */}
        <span
          className={`connection-badge ${
            isConnected ? "connected" : ""
          }`}
        >
          {isConnected ? "Live" : "Offline"}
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

        <select id="app-service" disabled>
          <option>All connected apps</option>
        </select>

        <label>Detection mode</label>

        <div className="detection-mode">
          <Zap size={16} />
          <span>Real-time monitoring</span>
        </div>
      </div>

      <div className="sidebar-footer">

        {/* Dynamic backend connection status */}
        <div className="status-row">
          <span
            className={`status-dot ${
              isConnected ? "connected" : ""
            }`}
          />

          {isConnected
            ? "Backend connected"
            : "Backend not connected"}
        </div>

        <p>LogLens V2.0</p>
      </div>
    </aside>
  );
}

export default Sidebar;