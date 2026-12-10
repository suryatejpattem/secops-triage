-- Overview of a Zeek conn.log. Run from the repository root:
--   duckdb < queries/conn_overview.sql

-- 1. Connection outcomes: how many completed, were refused, or got no answer.
SELECT conn_state, COUNT(*) AS n
FROM read_json_auto('logs/zeek/conn.log', format = 'newline_delimited')
GROUP BY conn_state
ORDER BY n DESC;

-- 2. Destinations that sent us the most data.
SELECT "id.resp_h"                     AS dst,
       COUNT(*)                        AS conns,
       SUM(COALESCE(resp_bytes, 0))    AS bytes_in
FROM read_json_auto('logs/zeek/conn.log', format = 'newline_delimited')
GROUP BY dst
ORDER BY bytes_in DESC
LIMIT 20;

-- 3. Sources with many failed connection attempts: scanning, or a broken client.
--    S0 = no answer at all (dropped, or nothing there). REJ = refused (host up,
--    port closed). Many ports on one host is a probe. One port on many hosts
--    is a sweep.
SELECT "id.orig_h"                                AS src,
       COUNT(*)                                   AS failed_attempts,
       COUNT(*) FILTER (WHERE conn_state = 'S0')  AS unanswered,
       COUNT(*) FILTER (WHERE conn_state = 'REJ') AS refused,
       COUNT(DISTINCT "id.resp_p")                AS distinct_ports,
       COUNT(DISTINCT "id.resp_h")                AS distinct_hosts
FROM read_json_auto('logs/zeek/conn.log', format = 'newline_delimited')
WHERE conn_state IN ('S0', 'REJ')
GROUP BY src
HAVING COUNT(*) > 20
ORDER BY failed_attempts DESC;
