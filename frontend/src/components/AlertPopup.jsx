import {
  TriangleAlert,
  X,
  LoaderCircle,
  CheckCircle,
} from "lucide-react";

export default function AlertPopup({
  incident,
  onClose,
  onView,
}) {
  return (
    <div className="alert-popup" role="alert">
      <div className="popup-header">
        <TriangleAlert size={21} />

        <strong>New error detected</strong>

        <button
          className="icon-button"
          onClick={onClose}
          aria-label="Dismiss alert"
        >
          <X size={18} />
        </button>
      </div>

      <div className="popup-body">
        <h3>{incident.title}</h3>

        <span className="severity-tag">
          {incident.severity} severity
        </span>

        <p>{incident.log.application}</p>

        <div className="raw-error">
          {incident.log.message}
        </div>

        {incident.status === "investigating" && (
          <div className="investigation-status">
            <LoaderCircle
              size={16}
              className="spinner"
            />
            AI investigation in progress...
          </div>
        )}

        {incident.status === "completed" && (
          <div className="investigation-status completed">
            <CheckCircle size={16} />
            AI investigation completed
          </div>
        )}

        {incident.status === "failed" && (
          <p>AI investigation unavailable.</p>
        )}

        <button
          className="primary-button"
          onClick={onView}
        >
          View incident
        </button>
      </div>
    </div>
  );
}