# LogLite

Lightweight SIEM log viewer and analysis tool. Indexes large Elasticsearch NDJSON exports into SQLite for fast querying, then serves a single-page browser UI for interactive investigation.

## Features

- **Log Explorer** - Filter, sort, search, and paginate millions of events
- **Security Flagging** - Automatic detection of suspicious processes, credential access, lateral movement indicators, LOLBin abuse, encoded commands, and more
- **Beaconing / C2 Analysis** - Identifies periodic network connections with jitter scoring
- **Lateral Movement Map** - Visualizes logon events (RDP, network, service) between hosts
- **Process Tree** - Reconstructs parent/child process chains with interleaved activity timelines (network, DNS, file creation, pipe, etc.)
- **CSV Export** - Export filtered results for downstream analysis

## Requirements

- Python 3.9+
- [Flask](https://pypi.org/project/Flask/)
- [orjson](https://pypi.org/project/orjson/)

Install dependencies:

```bash
pip install flask orjson
```

## Quick Start

```bash
# Place your NDJSON export alongside the scripts (or use --file)
python siem_server.py

# Or specify a custom path and port
python siem_server.py --file /path/to/Siem_Export.json --port 9090
```

Open `http://localhost:8080` in your browser.

On first run, LogLite streams the entire NDJSON file and builds a SQLite index (`.v3.db`). Subsequent runs reuse the cached index if the JSON file hasn't changed.

### CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--file PATH` | `./Siem_Export.json` | Path to the NDJSON export file |
| `--port PORT` | `8080` | HTTP server port |
| `--no-cache` | off | Build index in memory (don't write `.db` to disk) |

## SIEM Export File Format

LogLite expects an **NDJSON** (newline-delimited JSON) file where each line is a single Elasticsearch hit document with the standard `_source` wrapper. This is the format produced by Elasticsearch/Kibana "Saved Objects" export or tools like `elasticdump`.

### Structure

Each line must be a JSON object containing at minimum a `_source` key:

```jsonc
{"_source": { /* the actual log event fields */ }}
```

### Expected `_source` Fields

```jsonc
{
  "_source": {
    "@timestamp": "2026-03-15T08:23:41.000Z",   // ISO 8601 timestamp (required)

    "host": {
      "hostname": "WORKSTATION-01",               // hostname (used for filtering/grouping)
      "ip": ["10.0.1.50", "fe80::1"]              // host IPs (used for lateral movement resolution)
    },

    "data_stream": {
      "dataset": "windows.sysmon_operational"      // dataset name (used for filtering)
    },

    "log.level": "information",                    // or nested: "log": { "level": "information" }

    "winlog": {
      "event_id": 1,                               // Sysmon/Windows event ID (integer or string)
      "channel": "Microsoft-Windows-Sysmon/Operational",
      "event_data": {                              // Sysmon structured fields
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "User": "DOMAIN\\user",
        "ProcessGuid": "{abc-123}",
        "ParentProcessGuid": "{abc-100}",
        "ProcessId": "4512",
        "ParentProcessId": "1024",
        // ... other Sysmon event_data fields
      }
    },

    "process": {
      "name": "cmd.exe"                            // process name (used for filtering)
    },

    "agent": {
      "name": "agent-01"                           // agent/forwarder name
    },

    "message": "Process Create:\nRuleName: ...\n..." // full event message text
  }
}
```

### Key Sysmon Event IDs Parsed

| EID | Type | Extra Tables |
|-----|------|-------------|
| 1 | Process Create | `process_creates` (full tree support) |
| 3 | Network Connection | `network_events` (beaconing analysis) |
| 5 | Process Terminated | `process_activity` |
| 8 | CreateRemoteThread | `process_activity` |
| 10 | Process Access | `process_activity` |
| 11 | File Create | `process_activity` |
| 17/18 | Pipe Created/Connected | `process_activity` |
| 22 | DNS Query | `process_activity` |
| 4624 | Logon Event | `logon_events` (lateral movement) |

### Generating an Export from Splunk

If using Splunk, export your data as JSON with one event per line. Wrap each event so the structure matches `{"_source": { ... }}`. A screenshot of a working Splunk JSON config is included in `Splunk_Json_Config.png`.

### Generating an Export from Elasticsearch

```bash
# Using elasticdump
elasticdump \
  --input=http://localhost:9200/your-index \
  --output=Siem_Export.json \
  --type=data \
  --limit=10000

# Or using the Elasticsearch scroll API / Kibana Discover export
```

## How It Works

1. **Indexing** - `siem_server.py` streams the NDJSON file line-by-line, parsing each event and inserting into SQLite tables (`logs`, `network_events`, `logon_events`, `process_creates`, `process_activity`, `host_ips`). Security anomaly flags are computed during indexing.

2. **Caching** - The SQLite database is written to disk as `Siem_Export.v3.db` alongside the JSON file. If the DB is newer than the JSON, it's reused instantly.

3. **Serving** - Flask serves a REST API (`/api/logs`, `/api/stats`, `/api/beaconing`, `/api/lateral`, `/api/process/tree`, etc.) and the single-file HTML viewer (`siem_viewer.html`).

4. **Viewing** - The browser UI fetches data via the API. All filtering, pagination, and sorting happen server-side in SQLite. The detail panel reads the original JSON line by byte offset for full fidelity.

## Project Structure

```
siem_server.py      # Python backend - indexer + Flask API
siem_viewer.html    # Single-file frontend (HTML + CSS + JS)
Siem_Export.json    # Your NDJSON export (not committed)
Siem_Export.v3.db   # Auto-generated SQLite cache (not committed)
```

## License

MIT
