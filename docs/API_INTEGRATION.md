# LogLens — API Integration Guide

**Version:** 2.0.0  
**Last updated:** December 11, 2026  
**Status:** Locally tested — external testing pending

## 1. Overview

LogLens is a real-time application log monitoring and AI-powered error investigation system.

External applications can submit logs through the REST API. LogLens processes these logs through RabbitMQ, identifies errors using local machine learning and pattern-based detection, stores incidents, generates real-time alerts and performs AI-assisted investigations.

## 2. Base URL

Local testing:

`http://127.0.0.1:8000`

Interactive API documentation:

`http://127.0.0.1:8000/docs`

The external HTTPS endpoint will be provided when deployment is configured.

## 3. Authentication

All log ingestion requests require the following HTTP headers:

- X-API-Key: Your assigned API key
- Content-Type: application/json

API keys must be stored securely in backend environment variables. Do not expose them in frontend applications or public repositories.

## 4. Available ingestion endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | /api/logs/ingest | Submit an individual log |
| POST | /api/logs/batch | Submit multiple logs |
| GET | /api/health | Check service status |

## 5. Single log ingestion

**Endpoint:** POST /api/logs/ingest

**Request body example:**

```json
{
    "application": "Payment Service",
    "level": "ERROR",
    "message": "Database connection timed out"
}
```

**Successful response — HTTP 202:**

```json
{
    "status": "accepted",
    "message": "Log accepted for processing.",
    "logId": "a277a9cf-6f26-4a95-b4dd-28c64f523769"
}
```

A successful response confirms RabbitMQ acceptance. Error detection and AI investigation occur separately.

## 6. Request fields

| Field | Type | Required | Description |
|---|---|---|---|
| application | String | Yes | Application or service name, up to 255 characters |
| level | String | Yes | Supported application log level |
| message | String | Yes | Log content, up to 16,000 characters |
| timestamp | ISO 8601 datetime | No | Event timestamp including timezone |

If the timestamp is omitted, LogLens assigns the current UTC time.

Supported log levels:

- DEBUG
- INFO
- WARN
- WARNING
- ERROR
- CRITICAL
- FATAL

LogLens independently determines incident severity.

## 7. Batch log ingestion

**Endpoint:** POST /api/logs/batch

A batch must contain between 1 and 50 logs.

**Request body example:**

```json
{
    "logs": [
        {
            "application": "Customer Portal",
            "level": "INFO",
            "message": "User login successful"
        },
        {
            "application": "Payment Service",
            "level": "ERROR",
            "message": "Payment transaction failed"
        },
        {
            "application": "Database Service",
            "level": "CRITICAL",
            "message": "Database connection refused"
        }
    ]
}
```

**Successful response:**

```json
{
    "status": "accepted",
    "acceptedCount": 3,
    "logIds": [
        "ae315e24-fed4-4717-8c74-7e65da7324fe",
        "5b297af8-1a72-485e-860f-61287eac5380",
        "d5c723f7-26c2-45d3-b172-d190b8481de3"
    ]
}
```

## 8. HTTP response codes

| Status | Meaning |
|---|---|
| 202 | Log accepted for processing |
| 401 | Missing or invalid API key |
| 422 | Invalid request data |
| 503 | Ingestion service unavailable or publication not fully confirmed |

Batch publication is not atomic. Some logs may be accepted before a publication failure occurs. Inspect the acceptedCount, acceptedLogIds and uncertainLogId fields when provided.

Automatic retries may produce duplicate records because client-side idempotency is not currently implemented.

## 9. Processing workflow

Client Application → LogLens REST API → RabbitMQ → Local Error Detection → Database Storage → Real-Time Alerts → AI Investigation

Normal application logs are subject to daily rotation. Error records, incidents and required investigation evidence are retained.

## 10. Security and privacy

- Use HTTPS for external integration.
- Store API keys securely on the server.
- Remove passwords, access tokens and confidential customer information before submitting logs.
- Do not transmit sensitive production logs to external AI services without authorization.
- Use synthetic or sanitized logs during initial integration testing.

## 11. Integration testing status

The following have been successfully verified in the local environment:

- Single log ingestion
- Batch log ingestion
- RabbitMQ delivery
- Local machine learning classification
- Pattern-based error detection
- Real-time error alerts
- AI investigation
- Database storage
- Valid API key authentication
- Invalid API key rejection
- Missing API key rejection
- Input validation

External connectivity, production load testing and deployment security remain pending.

## 12. Technology stack

- FastAPI
- Python
- RabbitMQ
- SQLite
- Scikit-learn
- React
- Groq AI