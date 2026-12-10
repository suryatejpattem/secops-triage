-- Beaconing candidates: source/destination/port triples whose connections
-- arrive at suspiciously regular intervals. Run from the repository root:
--   duckdb < queries/beaconing.sql
--
-- cv (coefficient of variation) = stddev / mean of the gaps between connections.
-- Near 0 means machine-regular. Most low-cv results are benign software
-- (update checks, telemetry, sync clients) -- identify each one before acting.

WITH conns AS (
    SELECT "id.orig_h" AS src,
           "id.resp_h" AS dst,
           "id.resp_p" AS dport,
           ts
    FROM read_json_auto('logs/zeek/conn.log', format = 'newline_delimited')
    WHERE ts IS NOT NULL
),
gaps AS (
    SELECT src, dst, dport,
           ts - LAG(ts) OVER (PARTITION BY src, dst, dport ORDER BY ts) AS gap_s
    FROM conns
)
SELECT src, dst, dport,
       COUNT(*)                                           AS gaps,  -- connections - 1
       ROUND(AVG(gap_s), 1)                               AS mean_gap_s,
       ROUND(STDDEV_POP(gap_s), 1)                        AS stddev_s,
       ROUND(STDDEV_POP(gap_s) / NULLIF(AVG(gap_s), 0), 3) AS cv
FROM gaps
WHERE gap_s IS NOT NULL          -- the first connection of each triple has no gap
GROUP BY src, dst, dport
HAVING COUNT(*) >= 8             -- at least 9 connections before we judge regularity
ORDER BY cv ASC, gaps DESC
LIMIT 25;
