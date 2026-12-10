-- Put names on beaconing candidates. conn.log knows the destination IP.
-- ssl.log knows the server name (SNI) the client asked for. Zeek's uid joins them.
-- Run from the repository root:  duckdb < queries/beacon_names.sql

WITH conn AS (
    SELECT * FROM read_json_auto('logs/zeek/conn.log', format = 'newline_delimited')
),
gaps AS (
    SELECT "id.orig_h" AS src, "id.resp_h" AS dst, "id.resp_p" AS dport,
           ts - LAG(ts) OVER (PARTITION BY "id.orig_h", "id.resp_h", "id.resp_p"
                              ORDER BY ts) AS gap_s
    FROM conn
),
candidates AS (
    SELECT src, dst, dport,
           COUNT(*)                                            AS gaps,
           ROUND(STDDEV_POP(gap_s) / NULLIF(AVG(gap_s), 0), 3) AS cv
    FROM gaps
    WHERE gap_s IS NOT NULL
    GROUP BY src, dst, dport
    HAVING COUNT(*) >= 8
)
SELECT c.src, c.dst, c.dport, c.gaps, c.cv,
       string_agg(DISTINCT s.server_name, ', ') AS server_names
FROM candidates c
JOIN conn k
  ON k."id.orig_h" = c.src AND k."id.resp_h" = c.dst AND k."id.resp_p" = c.dport
LEFT JOIN read_json_auto('logs/zeek/ssl.log', format = 'newline_delimited') s
  ON s.uid = k.uid
GROUP BY c.src, c.dst, c.dport, c.gaps, c.cv
ORDER BY c.cv ASC
LIMIT 25;
