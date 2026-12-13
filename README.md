# secops-triage

[![CI](https://github.com/suryatejpattem/secops-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/suryatejpattem/secops-triage/actions/workflows/ci.yml)

Turns network telemetry into a short list of things worth a second look.
It reads Zeek logs as a stream, extracts the destinations and names a host
talked to, and ranks them, without ever loading a whole log into memory.

## The problem

A busy Zeek sensor writes millions of records daily. An analyst asking "what
did this host talk to, and what's unusual?" needs that answer in seconds, from
logs larger than the machine's memory, and needs the answer to be honest about
any input it couldn't read.

## How it works

```mermaid
flowchart LR
    pcap[Packet capture] --> zeek[Zeek]
    zeek -->|conn.log, dns.log, ssl.log<br/>newline-delimited JSON| parser[Streaming parser]
    parser --> ind[Indicators:<br/>IPv4, IPv6, domains]
    ind --> cli[triage parse<br/>table or JSON]
    zeek --> sql[queries/*.sql<br/>DuckDB detections]
```

## Design decisions

- **Streaming generators, not DataFrames.** Logs routinely exceed memory.
  Each record is read, used and dropped, so memory stays flat whatever the
  file size.
- **Bad lines are skipped and counted.** One corrupt line must not cost the
  rest of a 40 GB file, but a silent skip hides data loss. Whenever a line is
  skipped, the count goes to stderr.
- **stdout carries data, stderr carries messages.** `triage parse --json`
  stays valid JSON when piped into `jq` or another tool.
- **Immutable indicators.** A record of what was observed shouldn't change
  after the fact, and frozen dataclasses are hashable, which makes
  deduplication trivial.
- **IPv4 and IPv6 typed separately.** Filters and enrichment treat the two
  differently.
- **JSON, not Zeek's TSV.** TSV carries its schema in comment lines most tools
  mishandle; JSON parses everywhere, including DuckDB.
- **Detections as versioned SQL.** `queries/` holds the scanning and
  beaconing logic so it can be reviewed, diffed and re-run.

## Usage

```bash
uv sync
mkdir -p logs/zeek
(cd logs/zeek && zeek -C -r /path/to/capture.pcap LogAscii::use_json=T \
    policy/protocols/conn/community-id-logging)
uv run triage parse logs/zeek
uv run triage parse logs/zeek --json --top 50 | jq -r '.[].value'
duckdb < queries/conn_overview.sql     # the queries read logs/zeek/
duckdb < queries/beaconing.sql
duckdb < queries/beacon_names.sql
```

## Results

Parsed **10,778** Zeek records from **41** minutes of traffic in **0.19 s**,
peak memory **19 MB** (`/usr/bin/time -v`). Extracted **1,729** unique
indicators (a value seen in two logs counts once per log). On a synthetic
1,000,000-record log (158 MB), peak memory stayed at **18 MB**, against
**1.1 GB** when the same file was loaded into a list. The beaconing query found
no machine-regular traffic: the lowest coefficient of variation among
candidates was 0.69, and the top candidates were browser, analytics and
advertising connections driven by page loads. A 41-minute capture can't show
slow pollers (hourly or daily check-ins); that needs a longer observation window.

## Limitations

- Zeek JSON only. No Suricata or cloud log support yet.
- Indicators are extracted and counted but not yet scored or enriched.
- Single-threaded and single-host.
- The SQL files read `logs/zeek/` relative to the repository root.
- If none of `conn.log`, `dns.log` or `ssl.log` is present (or they are empty),
  `triage parse` reports zero indicators without a warning.
- Beaconing is measured per destination IP. CDN addresses shared by many
  services mix unrelated traffic and can hide regular timing.

## What would change at 100× scale

At fleet scale the logs live in object storage or a SIEM, so the SQL moves to
where the data is (Athena, Splunk, a data lake) rather than the data moving to
the tool. The parser becomes a stage in a pipeline that a queue feeds,
partitioned by sensor, with the skipped-line count exported as a metric so a
broken sensor shows up on a dashboard instead of as a quiet gap.

## Roadmap

- [ ] Threat-intel enrichment with rate limits, retries and a cache
- [ ] Beaconing detection in the CLI
- [ ] Suricata alert triage
- [ ] Results delivered to Splunk
