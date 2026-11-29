-- 1. Identify IP addresses with 5 or more failed login attempts
SELECT 
    source_ip,
    COUNT(*) AS failed_attempts,
    MIN(event_timestamp) AS first_attempt,
    MAX(event_timestamp) AS last_attempt
FROM authentication_logs
WHERE event_status = 'FAILED'
GROUP BY source_ip
HAVING COUNT(*) >= 5
ORDER BY failed_attempts DESC;

-- 2. Detect successful logins occurring outside standard business hours (06:00 - 20:00)
SELECT 
    user_id,
    username,
    source_ip,
    event_timestamp
FROM authentication_logs
WHERE event_status = 'SUCCESS'
  AND (EXTRACT(HOUR FROM event_timestamp) < 6 OR EXTRACT(HOUR FROM event_timestamp) > 20)
ORDER BY event_timestamp DESC;
