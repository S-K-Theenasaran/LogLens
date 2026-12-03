# LogLens

**Explainable Machine Learning for Server Log Anomaly Detection**

LogLens is a standalone monitoring application that combines explainable machine learning, automated log collection, security threat detection, backend availability monitoring, privacy filtering, and real-time Slack notifications.

**Project status:** Enhanced working prototype — December 3, 2026  
**Original assessment submission:** November 23, 2026

All machine learning models execute locally without external AI APIs.

## Key Features

### Machine Learning

- Isolation Forest anomaly detection.
- Local Outlier Factor (LOF) anomaly detection.
- Drain3 log template mining.
- Chronological training and testing splits.
- Time-window feature extraction.
- Unknown log template detection.
- Automated anomaly prediction.
- Incident grouping.
- Explainable anomaly results.

### Live Monitoring

- Automated log collection through RabbitMQ.
- SQLite persistence for live logs, predictions, explanations, and security events.
- Independent background monitoring workers.
- Automatically refreshing Streamlit dashboard.
- Backend service identification.
- Automated startup script.

### Privacy Protection

- Reusable Node.js backend connector.
- Winston logging integration.
- Privacy filtering before RabbitMQ transmission.
- Developer-approved diagnostic templates.
- Suppression of untrusted free-text messages.
- Preservation of validated IPv4 and IPv6 addresses.
- Preservation of approved HTTP status codes.

The connector uses strict structured logging to reduce the risk of transmitting personal information. Arbitrary free-text sanitization is not guaranteed to identify every form of PII.

### Security and System Failure Detection

- Failed authentication attempts.
- Potential brute-force attacks.
- Suspicious source IP identification.
- Unauthorized access.
- Application failures.
- Database connection failures.
- Service unavailability.
- Memory exhaustion.
- Severity classification.

Potential brute-force attacks are detected when five failed login attempts from the same IP occur within a rolling 60-second window.

### Backend Availability Monitoring

- Heartbeat transmission every 15 seconds.
- Backend unreachability detection after 45 seconds without a heartbeat.
- Automatic recovery detection.
- Persistent backend status tracking.
- HIGH severity events for observed online backends that become unreachable.

A missing heartbeat may indicate a backend failure, network interruption, or messaging infrastructure outage.

### Slack Notifications

- Automatic HIGH and CRITICAL severity notifications.
- LOW and MEDIUM notification suppression.
- Persistent successful delivery tracking.
- Historical event exclusion on initial notification worker startup.
- Failed delivery retries.
- Five-minute cooldown for equivalent notifications.
- Immediate eligibility for escalation from HIGH to CRITICAL.
- Dashboard-independent notification delivery.

Mobile push notifications depend on the user's Slack and device notification settings.

## System Architecture

```text
External Backend
       |
       v
LogLens Privacy Connector
       |
       v
RabbitMQ Message Queue
       |
       v
LogLens Consumer
       |
       v
SQLite Database
       |
       +----------------------+
       |                      |
       v                      v
   ML Worker           Security Worker
       |                      |
       |               Heartbeat Monitor
       |                      |
       +----------+-----------+
                  |
                  v
          Stored Monitoring Results
                  |
          +-------+-------+
          |               |
          v               v
 Streamlit Dashboard   Notification Worker
                          |
                          v
                        Slack
                  HIGH / CRITICAL
```

## Technologies

| Technology | Purpose |
|---|---|
| Python | Core monitoring application |
| Pandas | Log processing |
| NumPy | Numerical computation |
| Scikit-learn | Machine learning |
| Drain3 | Log template mining |
| Streamlit | Monitoring dashboard |
| SQLite | Persistent storage |
| RabbitMQ | Asynchronous log transmission |
| Docker | RabbitMQ container hosting |
| Pika | Python RabbitMQ integration |
| Node.js | Reusable backend connector |
| Winston | Automatic logging integration |
| Amqplib | Node.js RabbitMQ integration |
| Compromise | Experimental text sanitization |
| Slack Incoming Webhooks | Security notifications |
| Pytest | Automated testing |

## Installation

### Prerequisites

- Python 3
- Node.js and npm
- Docker Desktop
- Git
- Slack workspace (optional for notifications)

### Clone the Repository

```powershell
git clone https://github.com/S-K-Theenasaran/LogLens.git
cd LogLens
```

### Configure Python

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install pandas numpy scikit-learn drain3 streamlit pytest pika

$env:PYTHONPATH = "$PWD\src"
```

### Configure the Node.js Connector

```powershell
cd connectors/nodejs
npm install
cd ../..
```

### Configure RabbitMQ

Start Docker Desktop before running the following commands.

For a new installation:

```powershell
docker run -d --name loglens-rabbitmq -p 127.0.0.1:5672:5672 -p 127.0.0.1:15672:15672 rabbitmq:4-management
```

For an existing installation:

```powershell
docker start loglens-rabbitmq
```

Verify RabbitMQ availability:

```powershell
docker exec loglens-rabbitmq rabbitmq-diagnostics -q ping
```

RabbitMQ Management Dashboard:

http://localhost:15672

The default local development credentials are `guest` and `guest`.

These default credentials are intended only for local development.

## Running LogLens

### Automatic Startup

From the project root:

```powershell
powershell -ExecutionPolicy Bypass -File .\start_loglens.ps1
```

The startup script launches:

1. RabbitMQ consumer.
2. Machine learning worker.
3. Security and heartbeat monitoring worker.
4. Slack notification worker.
5. Streamlit dashboard.

Open:

http://localhost:8501

RabbitMQ must be running before starting LogLens.

Do not launch multiple instances of the same monitoring worker.

### File Analysis Mode

To run only the dashboard:

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m streamlit run app.py
```

Upload a compatible `.log` or `.txt` file to perform anomaly detection.

## Backend Integration

The reusable Node.js connector is located in:

`connectors/nodejs/`

For local development, install the connector into a separate Node.js backend using its local filesystem path.

```powershell
npm install "C:\path\to\LogLens\connectors\nodejs"
```

Configure the backend environment:

```powershell
$env:LOGLENS_SERVICE_NAME = "MyBackend"
$env:RABBITMQ_URL = "amqp://localhost:5672"
```

The service name should be a static, non-sensitive identifier.

### Publish a Structured Log

```javascript
const {
    publishLog,
    registerTemplate
} = require("loglens-connector");

registerTemplate(
    "AUTH_FAILURE",
    "Authentication failed"
);

publishLog({
    level: "WARNING",
    eventType: "AUTH_FAILURE",
    sourceIP: "192.0.2.15",
    statusCode: 401
});
```

Example privacy-filtered output:

```text
2026-12-03 03:16:38 WARNING MyBackend Authentication failed status=401 from 192.0.2.15
```

Only trusted static templates should be registered. Do not register templates containing personal information, passwords, tokens, or dynamic user input.

Unknown event types produce a redacted diagnostic message instead of forwarding arbitrary text.

### Winston Integration

```javascript
const winston = require("winston");

const {
    LogLensTransport,
    registerTemplate
} = require("loglens-connector");

registerTemplate(
    "AUTH_FAILURE",
    "Authentication failed"
);

const logger = winston.createLogger({
    level: "info",
    transports: [
        new winston.transports.Console(),
        new LogLensTransport()
    ]
});

logger.warn("Authentication failed", {
    eventType: "AUTH_FAILURE",
    sourceIP: "192.0.2.15",
    statusCode: 401
});
```

The LogLens transport forwards approved event metadata and privacy-filtered diagnostic messages.

Other logging transports are controlled by the backend application and may require their own privacy safeguards.

### Enable Backend Heartbeats

```javascript
const {
    startHeartbeat,
    stopHeartbeat
} = require("loglens-connector");

startHeartbeat();
```

To stop heartbeat transmission:

```javascript
stopHeartbeat();
```

Each independently monitored backend should use a distinct service identifier.

### Connection Reliability

The connector includes:

- Automatic connection retries.
- Publisher confirmations.
- Connection and confirmation timeouts.
- An in-memory buffer of up to 1,000 pending logs.
- A maximum of three delivery attempts.
- Graceful handling of unavailable RabbitMQ connections.

Monitoring failures should not interrupt normal backend operations when the connector is used asynchronously.

## Slack Configuration

Create a Slack application with Incoming Webhooks enabled and authorize a notification channel.

Store the webhook in the `SLACK_WEBHOOK_URL` environment variable.

Never commit webhook URLs or credentials to GitHub.

To load an existing Windows user environment variable:

```powershell
$env:SLACK_WEBHOOK_URL = [Environment]::GetEnvironmentVariable("SLACK_WEBHOOK_URL", "User")
```

For production deployment, use an appropriate secret management solution.

### Severity Notification Policy

| Severity | Slack Notification |
|---|---|
| NORMAL | No |
| LOW | No |
| MEDIUM | No |
| HIGH | Yes |
| CRITICAL | Yes |

Repeated equivalent alerts are suppressed within the five-minute cooldown period. Suppressed events remain available for investigation.

## Supported Log Formats

### Structured Logs

```text
2026-11-18 10:00:00 INFO Server Health check passed
2026-11-18 10:05:00 WARNING Database Connection slow
2026-11-18 10:10:00 ERROR Auth Authentication failed
```

### Public Dataset Formats

- HDFS (`HDFS_2k.log`)
- BGL (`BGL_2k.log`)
- OpenStack (`OpenStack_2k.log`)

The file-analysis pipeline selects specialized parsers using recognizable filenames.

OpenStack uses one-minute windows, while HDFS and BGL use five-minute windows.

BGL processing avoids generating empty windows across sparse timestamps.

The live monitoring pipeline uses ten-second windows.

## Machine Learning Pipeline

1. Parse server log entries.
2. Split historical logs chronologically.
3. Learn Drain3 templates from training data only.
4. Apply learned templates to subsequent logs.
5. Extract template-count and severity-count features.
6. Align training and testing feature sets.
7. Train Isolation Forest and LOF.
8. Predict anomalous time windows.
9. Group nearby anomalies into incidents.
10. Generate descriptive feature-based explanations.
11. Display or persist monitoring results.

The live worker performs automated prediction on completed monitoring windows.

## Synthetic Dataset Evaluation

An earlier synthetic evaluation used 50 five-minute windows with two deliberately injected high-volume anomalies.

The first 40 windows were used for training and the final 10 for testing.

### Recorded Results

| Metric | Isolation Forest | LOF |
|---|---:|---:|
| Test windows | 10 | 10 |
| True positives | 2 | 2 |
| False positives | 0 | 1 |
| False negatives | 0 | 0 |
| True negatives | 8 | 7 |
| Precision | 1.0000 | 0.6667 |
| Recall | 1.0000 | 1.0000 |
| F1 score | 1.0000 | 0.8000 |

These are historical synthetic evaluation results and have not been revalidated following subsequent feature-engineering and live-monitoring changes.

Recorded results:

`docs/synthetic_evaluation.csv`

## Public Dataset Testing

The original pipeline was successfully executed on three public log samples on November 22, 2026.

| Dataset | Training Windows | Testing Windows | Isolation Forest Anomalies | LOF Anomalies |
|---|---:|---:|---:|---:|
| HDFS | 393 | 61 | 8 | 1 |
| BGL | 664 | 167 | 0 | 8 |
| OpenStack | 12 | 3 | 0 | 0 |

These are historical predicted anomaly counts, not accuracy measurements.

Public dataset precision, recall, and F1 scores have not been established using ground-truth labels.

The full HDFS benchmark requires block-level evaluation rather than only time-window anomaly counts.

## Testing

Run the automated Python tests:

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m pytest tests -v
```

### Historical Automated Test Results

**7 passed — November 22, 2026**

Original test coverage includes:

- Anomaly explanation.
- Incident grouping.
- Template counts.
- Unknown templates.
- Severity counts.
- Empty time windows.
- Missing-column validation.

### Additional Prototype Verification

| Functionality | Result |
|---|---|
| RabbitMQ log transmission | Passed |
| Live SQLite storage | Passed |
| Live ML anomaly predictions | Passed |
| Synthetic PII filtering | Passed |
| IPv4 preservation | Passed |
| IPv6 preservation | Passed |
| Winston transport integration | Passed |
| Backend identification | Passed |
| Potential brute-force detection | Passed |
| System failure detection | Passed |
| Severity classification | Passed |
| HIGH Slack notification | Passed |
| CRITICAL Slack notification | Passed |
| LOW and MEDIUM notification blocking | Passed |
| Automatic Slack delivery | Passed |
| Persistent webhook configuration | Previously verified |
| RabbitMQ connection failure handling | Passed |
| Heartbeat transmission | Passed |
| Backend downtime detection | Passed |
| Backend recovery detection | Passed |
| Cooldown decision logic | Passed |
| System startup after laptop restart | Passed |
| Post-restart log delivery | Passed |

Latest restart and log delivery verification: December 3, 2026.

These results reflect individual prototype tests and do not constitute comprehensive production validation.

## Streamlit Dashboard

The dashboard provides three monitoring modes.

### Live Monitoring

- Analyzed windows.
- Normal and anomalous windows.
- Isolation Forest and LOF results.
- Model agreement.
- Incident history.
- Anomaly explanations.
- Anomaly score visualization.

### Security Monitoring

- Backend availability.
- Online and unreachable services.
- Security event counts.
- Severity distribution.
- Potential brute-force attacks.
- HIGH and CRITICAL events.
- Filterable security event history.

### File Analysis

- Log file uploading.
- Offline anomaly detection.
- Model comparison.
- Incident grouping.
- Descriptive explanations.
- Anomaly score charts.

## Current Limitations

- Public dataset ground-truth evaluation remains incomplete.
- Historical synthetic evaluation has not been rerun.
- HDFS analysis uses time windows rather than block sessions.
- Training data is not guaranteed to contain only normal activity.
- Live model retraining and durable processing checkpoints require improvement.
- Parser selection for public datasets depends on recognizable filenames.
- Anomaly explanations indicate feature deviations rather than confirmed root causes.
- Security detections identify potential threats, not confirmed attackers.
- Security processing requires further scalability improvements.
- Brute-force detection requires improved separation between independent backend services.
- Node.js is the currently implemented reusable backend connector.
- Other programming languages require compatible connectors.
- In-memory buffered logs may be lost during backend crashes.
- Delivery retries may produce duplicate logs.
- Sustained outages and same-process reconnection require further testing.
- Heartbeats cannot distinguish backend crashes from network or broker failures.
- Background workers do not yet have automatic crash supervision.
- Comprehensive production privacy validation remains necessary.
- Slack delivery tracking cannot guarantee exactly-once notifications.
- Live notification cooldown behavior requires additional end-to-end testing.
- Slack mobile push notification testing remains pending.
- A replacement Slack webhook must be configured before further notification delivery testing.
- LogLens must remain running to monitor backend services and generate alerts.

## Repository

https://github.com/S-K-Theenasaran/LogLens

## Project Purpose

LogLens demonstrates how explainable machine learning, structured privacy-aware log collection, rule-based security detection, service availability monitoring, and automated notifications can operate together in an independent server monitoring system.