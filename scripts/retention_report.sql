BEGIN TRANSACTION READ ONLY;

WITH parsed AS (
    SELECT
        l.is_error,
        EXISTS (
            SELECT 1
            FROM incidents i
            WHERE i.log_id = l.id
        ) AS incident_linked,
        CASE
            WHEN pg_input_is_valid(
                l.received_at, 'timestamp with time zone'
            )
            THEN l.received_at::timestamptz
        END AS received_time
    FROM logs l
)

SELECT
    COUNT(*) AS total_logs,
    COUNT(*) FILTER (
        WHERE is_error = false
        AND received_time < NOW() - INTERVAL '30 days'
    ) AS normal_logs_for_review,
    COUNT(*) FILTER (
        WHERE is_error = true
        AND received_time < NOW() - INTERVAL '90 days'
    ) AS error_logs_for_review,
    COUNT(*) FILTER (
        WHERE incident_linked
    ) AS protected_incident_logs,
    COUNT(*) FILTER (
        WHERE received_time IS NULL
    ) AS invalid_timestamps
FROM parsed;

COMMIT;
