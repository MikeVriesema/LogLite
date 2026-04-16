#!/usr/bin/env python3
"""LogLite - Lightweight SIEM log viewer and analysis server.

Indexes a large Elasticsearch NDJSON export into SQLite for fast querying.
Includes beaconing/C2 analysis and lateral movement builder.

Usage: python siem_server.py [--file PATH] [--port PORT]
"""

import argparse
import csv
import io
import math
import os
import re
import sqlite3
import statistics
import sys
import time
from pathlib import Path

import orjson
from flask import Flask, Response, jsonify, request, send_file

app = Flask(__name__)

DB = None
DATA_FILE = None
VIEWER_HTML = None
DB_SCHEMA_VERSION = 3

SYSMON_EVENTS = {
    "1": "Process Create", "2": "File Creation Time Changed",
    "3": "Network Connection", "4": "Sysmon Service State Changed",
    "5": "Process Terminated", "6": "Driver Loaded",
    "7": "Image Loaded", "8": "CreateRemoteThread",
    "9": "RawAccessRead", "10": "Process Access",
    "11": "File Create", "12": "Registry Object Added/Deleted",
    "13": "Registry Value Set", "14": "Registry Object Renamed",
    "15": "FileCreateStreamHash", "16": "Sysmon Config State Changed",
    "17": "Pipe Created", "18": "Pipe Connected",
    "19": "WMI Event Filter", "20": "WMI Event Consumer",
    "21": "WMI Event ConsumerToFilter", "22": "DNS Query",
    "23": "File Delete Archived", "24": "Clipboard Change",
    "25": "Process Tampering", "26": "File Delete Logged", "255": "Error",
}

LOGON_TYPES = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive", "11": "CachedInteractive",
}

# --- Security anomaly detection ---
SUSPICIOUS_PROCESSES = {
    "mimikatz", "procdump", "psexec", "psexesvc", "sharphound",
    "bloodhound", "rubeus", "seatbelt", "winpeas", "linpeas",
    "lazagne", "crackmapexec", "impacket", "secretsdump",
    "ntdsutil", "ntdsaudit", "vssadmin", "wmic", "csvde", "ldifde",
    "powershell_ise", "ncat", "nmap", "netcat", "nc", "nc64",
    "certutil", "bitsadmin", "mshta", "regsvr32", "rundll32",
    "cscript", "wscript", "msiexec", "installutil", "regasm",
    "regsvcs", "cmstp", "nltest", "dsquery", "adfind",
    "pwddump",
}

SUSPICIOUS_PATHS = [
    r"\\temp\\", r"\\tmp\\", r"\\appdata\\local\\temp",
    r"\\public\\", r"\\programdata\\",
    r"\\users\\.*\\downloads\\",
    r"\\perflogs\\",
]

SUSPICIOUS_PIPES = {"psexec", "msagent_", "isapi", "atsvc", "svcctl", "samr", "lsarpc", "epmapper"}

SUSPICIOUS_MESSAGE_PATTERNS = [
    (r"lsass\.exe", "lsass_access"),
    (r"(?:mimikatz|sekurlsa|kerberos::)", "credential_tool"),
    (r"(?:Invoke-|IEX|DownloadString|DownloadFile|FromBase64String|EncodedCommand|-[eE]nc\s)", "powershell_suspicious"),
    (r"(?:net\s+user|net\s+group|net\s+localgroup|whoami|systeminfo|ipconfig\s*/all)", "recon_command"),
    (r"(?:password|credential|ntds\.dit|sam\s+database|hashdump)", "credential_ref"),
    (r"(?:DCSync|DCShadow|Golden\s*Ticket|Silver\s*Ticket|Pass.the.Hash)", "attack_technique"),
    (r"(?:schtasks|at\s+\d|sc\s+create|reg\s+add.*\\run)", "persistence"),
    (r"(?:certutil.*-decode|certutil.*-urlcache|bitsadmin.*\/transfer)", "lolbin_abuse"),
    (r"(?:Temporary failure in name resolution|connection refused|timeout)", "network_error"),
    (r"(?:failed|failure|denied|unauthorized|forbidden)", "auth_failure"),
    (r"(?:pwddump|ntdsaudit|users\.csv|ntds\.dit|ntds\.jfm)", "ad_dump"),
]

_MSG_PATTERNS = [(re.compile(p, re.IGNORECASE), tag) for p, tag in SUSPICIOUS_MESSAGE_PATTERNS]
_SUSP_PATH_RE = re.compile("|".join(SUSPICIOUS_PATHS), re.IGNORECASE)

# Regex for parsing EID 3 network connection messages
_NET_MSG_RE = re.compile(
    r"Image:\s*(.+?)\n.*?"
    r"Protocol:\s*(\w+)\n.*?"
    r"Initiated:\s*(\w+)\n.*?"
    r"SourceIp:\s*(.+?)\n.*?"
    r"SourcePort:\s*(\d+)\n.*?"
    r"DestinationIp:\s*(.+?)\n.*?"
    r"DestinationPort:\s*(\d+)",
    re.DOTALL
)
_NET_DST_HOST_RE = re.compile(r"DestinationHostname:\s*(.+?)\n")


def detect_anomalies(src, hostname, dataset, event_id, process_name, message):
    """Return comma-separated security flag tags for a log event."""
    flags = []

    # High-value Sysmon event IDs
    if event_id == "8":
        flags.append("remote_thread")
    if event_id == "25":
        flags.append("process_tamper")

    # EID 10 - Process access to lsass with suspicious access rights
    if event_id == "10":
        winlog = src.get("winlog", {})
        ed = winlog.get("event_data", {}) if isinstance(winlog, dict) else {}
        if isinstance(ed, dict):
            target = ed.get("TargetImage", "")
            if "lsass" in target.lower():
                flags.append("lsass_access")
            granted = ed.get("GrantedAccess", "")
            if granted in ("0x1010", "0x1038", "0x1fffff", "0x1410", "0x143a"):
                flags.append("suspicious_access_rights")

    # EID 17/18 - Suspicious pipe names
    if event_id in ("17", "18") and message:
        msg_lower = message.lower()
        for pipe in SUSPICIOUS_PIPES:
            if pipe in msg_lower:
                flags.append("suspicious_pipe")
                break

    # EID 19/20/21 - WMI persistence
    if event_id in ("19", "20", "21"):
        flags.append("wmi_activity")

    # EID 7 - Image loaded from suspicious path
    if event_id == "7" and message:
        if _SUSP_PATH_RE.search(message):
            flags.append("image_loaded_temp")

    # EID 11 - Executable file creation
    if event_id == "11" and message:
        msg_lower = message.lower()
        for ext in (".exe", ".dll", ".ps1", ".bat", ".vbs", ".cmd", ".scr", ".hta"):
            if ext in msg_lower:
                flags.append("file_create_exe")
                break

    # EID 1 - Process creation with encoded commands
    if event_id == "1" and message:
        if re.search(r"-[eE]nc\s|-[eE]ncodedcommand\s", message):
            flags.append("process_create_encoded")

    # EID 22 - Suspicious DNS (long domains, base64-like)
    if event_id == "22" and message:
        m = re.search(r"QueryName:\s*(.+?)[\n\r]", message)
        if m:
            domain = m.group(1).strip()
            if len(domain) > 60:
                flags.append("dns_suspicious")
            elif re.search(r"[A-Za-z0-9+/]{20,}", domain.split(".")[0]):
                flags.append("dns_suspicious")

    # EID 4624 - Logon events
    if event_id == "4624":
        winlog = src.get("winlog", {})
        ed = winlog.get("event_data", {}) if isinstance(winlog, dict) else {}
        if isinstance(ed, dict):
            lt = ed.get("LogonType", "")
            user = ed.get("TargetUserName", "")
            if lt == "10":
                flags.append("rdp_logon")
            if lt == "3" and user and not user.endswith("$"):
                flags.append("network_logon")
            if lt == "5" and user and user not in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") and not user.endswith("$"):
                flags.append("service_logon")

    # Suspicious process names
    if process_name:
        pname = process_name.lower().replace(".exe", "")
        if pname in SUSPICIOUS_PROCESSES:
            flags.append("suspicious_process")

    # Check winlog event_data for suspicious images/commands
    winlog = src.get("winlog", {})
    if isinstance(winlog, dict):
        ed = winlog.get("event_data", {})
        if isinstance(ed, dict):
            image = ed.get("Image", "")
            if image:
                img_lower = image.lower()
                base = img_lower.rsplit("\\", 1)[-1].replace(".exe", "")
                if base in SUSPICIOUS_PROCESSES:
                    if "suspicious_process" not in flags:
                        flags.append("suspicious_process")
                if _SUSP_PATH_RE.search(img_lower):
                    flags.append("suspicious_path")

            parent = ed.get("ParentImage", "")
            if parent:
                p_base = parent.lower().rsplit("\\", 1)[-1].replace(".exe", "")
                if p_base in SUSPICIOUS_PROCESSES:
                    flags.append("suspicious_parent")

            cmdline = ed.get("CommandLine", "")
            if cmdline and len(cmdline) > 500:
                flags.append("long_cmdline")

    # Error-level logs
    log_level = src.get("log.level", "")
    if not log_level:
        log_obj = src.get("log", {})
        if isinstance(log_obj, dict):
            log_level = log_obj.get("level", "")
    if log_level and log_level.lower() == "error":
        flags.append("error")

    # Message pattern matching
    if message:
        msg_scan = message[:2000]
        for pat, tag in _MSG_PATTERNS:
            if tag not in flags and pat.search(msg_scan):
                flags.append(tag)

    return ",".join(sorted(set(flags))) if flags else ""


def parse_network_message(message):
    """Parse Sysmon EID 3 message text for network connection fields."""
    m = _NET_MSG_RE.search(message)
    if not m:
        return None
    dst_host = ""
    hm = _NET_DST_HOST_RE.search(message)
    if hm:
        dst_host = hm.group(1).strip()
    return {
        "image": m.group(1).strip(),
        "protocol": m.group(2).strip(),
        "initiated": m.group(3).strip(),
        "src_ip": m.group(4).strip(),
        "src_port": m.group(5).strip(),
        "dst_ip": m.group(6).strip(),
        "dst_port": m.group(7).strip(),
        "dst_hostname": dst_host,
    }


def parse_msg_fields(message):
    """Parse 'Key: value' lines from Sysmon message text into dict."""
    fields = {}
    for line in message.split("\n"):
        idx = line.find(":")
        if idx > 0:
            key = line[:idx].strip()
            val = line[idx + 1:].strip()
            if key and val:
                fields[key] = val
    return fields


def extract_process_create(message, hostname, timestamp, log_id):
    """Parse EID 1 message into process_creates row tuple."""
    f = parse_msg_fields(message)
    pid = 0
    ppid = 0
    try:
        pid = int(f.get("ProcessId", 0))
    except (ValueError, TypeError):
        pass
    try:
        ppid = int(f.get("ParentProcessId", 0))
    except (ValueError, TypeError):
        pass
    return (
        log_id, timestamp, hostname,
        f.get("ProcessGuid", ""), f.get("ParentProcessGuid", ""),
        pid, ppid,
        f.get("Image", ""), f.get("CommandLine", ""),
        f.get("ParentImage", ""), f.get("ParentCommandLine", ""),
        f.get("User", ""), f.get("Hashes", ""),
    )


def extract_process_activity(message, event_id, hostname, timestamp, log_id):
    """Parse activity events (EID 3,5,8,10,11,17,18,22) into process_activity row."""
    f = parse_msg_fields(message)
    guid = ""
    action_type = ""
    summary = ""

    if event_id == "3":
        guid = f.get("ProcessGuid", "")
        action_type = "network"
        dst = f.get("DestinationIp", "?")
        port = f.get("DestinationPort", "?")
        proto = f.get("Protocol", "")
        summary = f"-> {dst}:{port} {proto}"

    elif event_id == "5":
        guid = f.get("ProcessGuid", "")
        action_type = "terminated"
        summary = f.get("Image", "").rsplit("\\", 1)[-1]

    elif event_id == "8":
        guid = f.get("SourceProcessGuid", "")
        action_type = "remote_thread"
        target = f.get("TargetImage", "?").rsplit("\\", 1)[-1]
        summary = f"-> {target}"

    elif event_id == "10":
        guid = f.get("SourceProcessGUID", "") or f.get("SourceProcessGuid", "")
        action_type = "process_access"
        target = f.get("TargetImage", "?").rsplit("\\", 1)[-1]
        access = f.get("GrantedAccess", "")
        summary = f"-> {target} ({access})"

    elif event_id == "11":
        guid = f.get("ProcessGuid", "")
        action_type = "file_create"
        summary = f.get("TargetFilename", "?")

    elif event_id in ("17", "18"):
        guid = f.get("ProcessGuid", "")
        action_type = "pipe"
        summary = f.get("PipeName", "?")

    elif event_id == "22":
        guid = f.get("ProcessGuid", "")
        action_type = "dns"
        qname = f.get("QueryName", "?")
        qresult = f.get("QueryResults", "")
        summary = qname + (f" -> {qresult}" if qresult else "")

    if not guid:
        return None

    return (log_id, timestamp, hostname, guid, event_id, action_type, summary)


def build_index(filepath, db_path=None):
    """Stream NDJSON file and build SQLite index with all tables."""
    # Check for cached DB with correct schema
    if db_path and os.path.exists(db_path):
        json_mtime = os.path.getmtime(filepath)
        db_mtime = os.path.getmtime(db_path)
        if db_mtime > json_mtime:
            print(f"Loading cached index from {db_path}...")
            conn = sqlite3.connect(db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA cache_size=-200000")
            try:
                ver = conn.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
                if ver and int(ver[0]) == DB_SCHEMA_VERSION:
                    count = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
                    print(f"Loaded {count:,} events from cache (schema v{DB_SCHEMA_VERSION}).")
                    return conn, count
                else:
                    print(f"Cache schema mismatch, rebuilding...")
            except Exception:
                print("Cache missing metadata, rebuilding...")
            conn.close()
            os.remove(db_path)

    # Build fresh index
    if db_path:
        if os.path.exists(db_path):
            os.remove(db_path)
        conn = sqlite3.connect(db_path, check_same_thread=False)
    else:
        conn = sqlite3.connect(":memory:", check_same_thread=False)

    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute("PRAGMA cache_size=-200000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA mmap_size=1073741824")

    conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT INTO metadata VALUES ('schema_version', ?)", (str(DB_SCHEMA_VERSION),))

    conn.execute("""
        CREATE TABLE logs (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL,
            hostname TEXT, dataset TEXT, log_level TEXT, event_id TEXT,
            process_name TEXT, agent_name TEXT, message_preview TEXT,
            security_flags TEXT, byte_offset INTEGER NOT NULL
        )""")

    conn.execute("""
        CREATE TABLE network_events (
            id INTEGER PRIMARY KEY, log_id INTEGER,
            timestamp TEXT, hostname TEXT, process_image TEXT,
            protocol TEXT, src_ip TEXT, src_port TEXT,
            dst_ip TEXT, dst_port TEXT, dst_hostname TEXT, initiated TEXT
        )""")

    conn.execute("""
        CREATE TABLE logon_events (
            id INTEGER PRIMARY KEY, log_id INTEGER,
            timestamp TEXT, target_host TEXT, logon_type TEXT,
            target_user TEXT, target_domain TEXT,
            source_ip TEXT, source_workstation TEXT, auth_package TEXT
        )""")

    conn.execute("""
        CREATE TABLE host_ips (
            hostname TEXT, ip TEXT, PRIMARY KEY (hostname, ip)
        )""")

    conn.execute("""
        CREATE TABLE process_creates (
            id INTEGER PRIMARY KEY, log_id INTEGER, timestamp TEXT, hostname TEXT,
            process_guid TEXT, parent_guid TEXT, pid INTEGER, ppid INTEGER,
            image TEXT, commandline TEXT, parent_image TEXT, parent_commandline TEXT,
            user TEXT, hashes TEXT
        )""")

    conn.execute("""
        CREATE TABLE process_activity (
            id INTEGER PRIMARY KEY, log_id INTEGER, timestamp TEXT, hostname TEXT,
            process_guid TEXT, event_id TEXT, action_type TEXT, summary TEXT
        )""")

    file_size = os.path.getsize(filepath)
    print(f"Indexing {filepath} ({file_size / (1024**3):.1f} GB)...")

    count = 0
    errors = 0
    flagged = 0
    net_count = 0
    logon_count = 0
    proc_create_count = 0
    proc_activity_count = 0
    log_batch = []
    net_batch = []
    logon_batch = []
    proc_create_batch = []
    proc_activity_batch = []
    host_ips_seen = set()
    batch_size = 10000
    t0 = time.time()

    with open(filepath, "rb") as f:
        while True:
            offset = f.tell()
            line = f.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                rec = orjson.loads(line)
                src = rec.get("_source", {})

                timestamp = src.get("@timestamp", "")
                host = src.get("host", {})
                hostname = host.get("hostname", "") if isinstance(host, dict) else ""
                ds = src.get("data_stream", {})
                dataset = ds.get("dataset", "") if isinstance(ds, dict) else ""

                log_level = src.get("log.level", "")
                if not log_level:
                    log_obj = src.get("log", {})
                    if isinstance(log_obj, dict):
                        log_level = log_obj.get("level", "")

                winlog = src.get("winlog", {})
                event_id = ""
                if isinstance(winlog, dict):
                    eid_val = winlog.get("event_id", "")
                    if eid_val:
                        event_id = str(eid_val)

                proc = src.get("process", {})
                process_name = proc.get("name", "") if isinstance(proc, dict) else ""

                agent = src.get("agent", {})
                agent_name = agent.get("name", "") if isinstance(agent, dict) else ""

                message = src.get("message", "")
                if isinstance(message, str):
                    message_preview = message[:300]
                else:
                    message_preview = str(message)[:300]

                security_flags = detect_anomalies(
                    src, hostname, dataset, event_id, process_name, message_preview
                )
                if security_flags:
                    flagged += 1

                count += 1
                log_batch.append((
                    timestamp, hostname, dataset, log_level,
                    event_id, process_name, agent_name,
                    message_preview, security_flags, offset
                ))

                # Collect host IP mappings
                if isinstance(host, dict) and hostname:
                    ips = host.get("ip", [])
                    if isinstance(ips, list):
                        for ip in ips:
                            if ip and isinstance(ip, str) and not ip.startswith("fe80") and (hostname, ip) not in host_ips_seen:
                                host_ips_seen.add((hostname, ip))

                # EID 3: Network connections -> parse message
                if event_id == "3" and message:
                    net_data = parse_network_message(message)
                    if net_data:
                        net_count += 1
                        net_batch.append((
                            count, timestamp, hostname,
                            net_data["image"], net_data["protocol"],
                            net_data["src_ip"], net_data["src_port"],
                            net_data["dst_ip"], net_data["dst_port"],
                            net_data["dst_hostname"], net_data["initiated"],
                        ))

                # EID 4624: Logon events -> parse event_data
                if event_id == "4624" and isinstance(winlog, dict):
                    ed = winlog.get("event_data", {})
                    if isinstance(ed, dict):
                        logon_count += 1
                        logon_batch.append((
                            count, timestamp, hostname,
                            ed.get("LogonType", ""),
                            ed.get("TargetUserName", ""),
                            ed.get("TargetDomainName", ""),
                            ed.get("IpAddress", ""),
                            ed.get("WorkstationName", ""),
                            ed.get("AuthenticationPackageName", ""),
                        ))

                # EID 1: Process Create -> process_creates table
                if event_id == "1" and message and "Process Create" in message:
                    pc_row = extract_process_create(message, hostname, timestamp, count)
                    if pc_row:
                        proc_create_count += 1
                        proc_create_batch.append(pc_row)

                # EID 3,5,8,10,11,17,18,22: Process activity
                if event_id in ("3", "5", "8", "10", "11", "17", "18", "22") and message:
                    pa_row = extract_process_activity(message, event_id, hostname, timestamp, count)
                    if pa_row:
                        proc_activity_count += 1
                        proc_activity_batch.append(pa_row)

                # Flush batches
                if len(log_batch) >= batch_size:
                    conn.executemany(
                        "INSERT INTO logs (timestamp, hostname, dataset, log_level, "
                        "event_id, process_name, agent_name, message_preview, security_flags, byte_offset) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", log_batch)
                    log_batch.clear()
                if len(net_batch) >= 1000:
                    conn.executemany(
                        "INSERT INTO network_events (log_id, timestamp, hostname, process_image, "
                        "protocol, src_ip, src_port, dst_ip, dst_port, dst_hostname, initiated) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", net_batch)
                    net_batch.clear()
                if len(logon_batch) >= 1000:
                    conn.executemany(
                        "INSERT INTO logon_events (log_id, timestamp, target_host, logon_type, "
                        "target_user, target_domain, source_ip, source_workstation, auth_package) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", logon_batch)
                    logon_batch.clear()
                if len(proc_create_batch) >= 1000:
                    conn.executemany(
                        "INSERT INTO process_creates (log_id, timestamp, hostname, process_guid, parent_guid, "
                        "pid, ppid, image, commandline, parent_image, parent_commandline, user, hashes) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", proc_create_batch)
                    proc_create_batch.clear()
                if len(proc_activity_batch) >= 1000:
                    conn.executemany(
                        "INSERT INTO process_activity (log_id, timestamp, hostname, process_guid, "
                        "event_id, action_type, summary) VALUES (?, ?, ?, ?, ?, ?, ?)", proc_activity_batch)
                    proc_activity_batch.clear()

                if count % 100000 == 0:
                    conn.commit()
                    pct = (f.tell() / file_size) * 100
                    elapsed = time.time() - t0
                    rate = count / elapsed
                    eta = (file_size - f.tell()) / (f.tell() / elapsed) if f.tell() > 0 else 0
                    print(f"  {count:>10,} events | {pct:5.1f}% | {rate:,.0f} evt/s | "
                          f"{flagged:,} flagged | {net_count:,} net | {logon_count:,} logon | "
                          f"{proc_create_count:,} proc | ETA {eta:.0f}s")

            except Exception:
                errors += 1
                continue

    # Flush remaining batches
    if log_batch:
        conn.executemany(
            "INSERT INTO logs (timestamp, hostname, dataset, log_level, "
            "event_id, process_name, agent_name, message_preview, security_flags, byte_offset) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", log_batch)
    if net_batch:
        conn.executemany(
            "INSERT INTO network_events (log_id, timestamp, hostname, process_image, "
            "protocol, src_ip, src_port, dst_ip, dst_port, dst_hostname, initiated) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", net_batch)
    if logon_batch:
        conn.executemany(
            "INSERT INTO logon_events (log_id, timestamp, target_host, logon_type, "
            "target_user, target_domain, source_ip, source_workstation, auth_package) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", logon_batch)
    if proc_create_batch:
        conn.executemany(
            "INSERT INTO process_creates (log_id, timestamp, hostname, process_guid, parent_guid, "
            "pid, ppid, image, commandline, parent_image, parent_commandline, user, hashes) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", proc_create_batch)
    if proc_activity_batch:
        conn.executemany(
            "INSERT INTO process_activity (log_id, timestamp, hostname, process_guid, "
            "event_id, action_type, summary) VALUES (?, ?, ?, ?, ?, ?, ?)", proc_activity_batch)

    # Insert host IP mappings
    if host_ips_seen:
        conn.executemany("INSERT OR IGNORE INTO host_ips VALUES (?, ?)", list(host_ips_seen))

    conn.commit()
    elapsed = time.time() - t0
    print(f"Parsed {count:,} events in {elapsed:.1f}s ({errors} errors, {flagged:,} flagged, "
          f"{net_count:,} net, {logon_count:,} logon, {proc_create_count:,} proc_create, {proc_activity_count:,} proc_activity)")
    print("Building indexes...")

    t1 = time.time()
    conn.execute("CREATE INDEX idx_timestamp ON logs(timestamp)")
    conn.execute("CREATE INDEX idx_hostname ON logs(hostname)")
    conn.execute("CREATE INDEX idx_dataset ON logs(dataset)")
    conn.execute("CREATE INDEX idx_log_level ON logs(log_level)")
    conn.execute("CREATE INDEX idx_event_id ON logs(event_id)")
    conn.execute("CREATE INDEX idx_process ON logs(process_name)")
    conn.execute("CREATE INDEX idx_flags ON logs(security_flags)")
    conn.execute("CREATE INDEX idx_host_ts ON logs(hostname, timestamp)")
    conn.execute("CREATE INDEX idx_dataset_ts ON logs(dataset, timestamp)")
    conn.execute("CREATE INDEX idx_eid_ts ON logs(event_id, timestamp)")
    conn.execute("CREATE INDEX idx_flags_ts ON logs(security_flags, timestamp)")
    # Network event indexes
    conn.execute("CREATE INDEX idx_net_proc_dst ON network_events(process_image, dst_ip, dst_port)")
    conn.execute("CREATE INDEX idx_net_ts ON network_events(timestamp)")
    conn.execute("CREATE INDEX idx_net_dst ON network_events(dst_ip)")
    # Logon event indexes
    conn.execute("CREATE INDEX idx_logon_ts ON logon_events(timestamp)")
    conn.execute("CREATE INDEX idx_logon_type ON logon_events(logon_type)")
    conn.execute("CREATE INDEX idx_logon_src ON logon_events(source_ip)")
    conn.execute("CREATE INDEX idx_logon_user ON logon_events(target_user)")
    # Host IP index
    conn.execute("CREATE INDEX idx_hip_ip ON host_ips(ip)")
    # Process tree indexes
    conn.execute("CREATE INDEX idx_pc_guid ON process_creates(process_guid, hostname)")
    conn.execute("CREATE INDEX idx_pc_parent ON process_creates(parent_guid, hostname)")
    conn.execute("CREATE INDEX idx_pc_host ON process_creates(hostname, timestamp)")
    conn.execute("CREATE INDEX idx_pc_image ON process_creates(image)")
    conn.execute("CREATE INDEX idx_pa_guid ON process_activity(process_guid, hostname)")
    conn.execute("CREATE INDEX idx_pa_host ON process_activity(hostname, timestamp)")
    conn.commit()
    print(f"Indexes built in {time.time() - t1:.1f}s.")
    print(f"Ready. {count:,} events indexed in {time.time() - t0:.1f}s total.")
    return conn, count


# --- Caches ---
_filter_cache = None
_stats_cache = None


def get_filter_options():
    global _filter_cache
    if _filter_cache is None:
        _filter_cache = {
            "hostnames": [r[0] for r in DB.execute(
                "SELECT DISTINCT hostname FROM logs WHERE hostname != '' ORDER BY hostname").fetchall()],
            "datasets": [r[0] for r in DB.execute(
                "SELECT DISTINCT dataset FROM logs WHERE dataset != '' ORDER BY dataset").fetchall()],
            "log_levels": [r[0] for r in DB.execute(
                "SELECT DISTINCT log_level FROM logs WHERE log_level != '' ORDER BY log_level").fetchall()],
            "event_ids": [r[0] for r in DB.execute(
                "SELECT DISTINCT event_id FROM logs WHERE event_id != '' ORDER BY CAST(event_id AS INTEGER)").fetchall()],
            "process_names": [r[0] for r in DB.execute(
                "SELECT DISTINCT process_name FROM logs WHERE process_name != '' ORDER BY process_name").fetchall()],
            "sysmon_labels": SYSMON_EVENTS,
            "logon_types": LOGON_TYPES,
        }
    return _filter_cache


def get_stats():
    global _stats_cache
    if _stats_cache is not None:
        return _stats_cache

    total = DB.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    time_range = DB.execute("SELECT MIN(timestamp), MAX(timestamp) FROM logs").fetchone()
    flagged_count = DB.execute("SELECT COUNT(*) FROM logs WHERE security_flags != ''").fetchone()[0]
    net_total = DB.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
    logon_total = DB.execute("SELECT COUNT(*) FROM logon_events").fetchone()[0]

    by_hostname = {r[0]: r[1] for r in DB.execute(
        "SELECT hostname, COUNT(*) FROM logs WHERE hostname != '' GROUP BY hostname ORDER BY COUNT(*) DESC").fetchall()}
    by_dataset = {r[0]: r[1] for r in DB.execute(
        "SELECT dataset, COUNT(*) FROM logs WHERE dataset != '' GROUP BY dataset ORDER BY COUNT(*) DESC").fetchall()}
    by_log_level = {r[0]: r[1] for r in DB.execute(
        "SELECT log_level, COUNT(*) FROM logs WHERE log_level != '' GROUP BY log_level ORDER BY COUNT(*) DESC").fetchall()}

    by_event_id = {}
    for r in DB.execute(
        "SELECT event_id, COUNT(*) FROM logs WHERE event_id != '' GROUP BY event_id ORDER BY COUNT(*) DESC LIMIT 30").fetchall():
        by_event_id[r[0]] = {"count": r[1], "label": SYSMON_EVENTS.get(r[0], f"Event {r[0]}")}

    by_flag = {}
    for r in DB.execute(
        "SELECT security_flags, COUNT(*) FROM logs WHERE security_flags != '' GROUP BY security_flags ORDER BY COUNT(*) DESC LIMIT 50").fetchall():
        for flag in r[0].split(","):
            flag = flag.strip()
            if flag:
                by_flag[flag] = by_flag.get(flag, 0) + r[1]
    by_flag = dict(sorted(by_flag.items(), key=lambda x: -x[1]))

    timeline = []
    for r in DB.execute(
        "SELECT substr(timestamp, 1, 15) || '0' AS bucket, COUNT(*) "
        "FROM logs GROUP BY bucket ORDER BY bucket").fetchall():
        timeline.append({"bucket": r[0], "count": r[1]})

    _stats_cache = {
        "total_events": total, "flagged_count": flagged_count,
        "net_events": net_total, "logon_events": logon_total,
        "time_range": {"min": time_range[0], "max": time_range[1]},
        "by_hostname": by_hostname, "by_dataset": by_dataset,
        "by_log_level": by_log_level, "by_event_id": by_event_id,
        "by_flag": by_flag, "timeline": timeline,
    }
    return _stats_cache


VALID_SORT_COLS = {"timestamp", "hostname", "dataset", "log_level", "event_id", "process_name", "security_flags"}


def build_where():
    """Build WHERE clause and params from request args, including excludes."""
    conditions = []
    params = []

    hostname = request.args.get("hostname", "").strip()
    if hostname:
        hosts = [h.strip() for h in hostname.split(",") if h.strip()]
        conditions.append(f"hostname IN ({','.join('?' * len(hosts))})")
        params.extend(hosts)

    dataset = request.args.get("dataset", "").strip()
    if dataset:
        conditions.append("dataset = ?")
        params.append(dataset)

    log_level = request.args.get("log_level", "").strip()
    if log_level:
        levels = [l.strip() for l in log_level.split(",") if l.strip()]
        conditions.append(f"log_level IN ({','.join('?' * len(levels))})")
        params.extend(levels)

    event_id = request.args.get("event_id", "").strip()
    if event_id:
        eids = [e.strip() for e in event_id.split(",") if e.strip()]
        conditions.append(f"event_id IN ({','.join('?' * len(eids))})")
        params.extend(eids)

    time_from = request.args.get("time_from", "").strip()
    if time_from:
        conditions.append("timestamp >= ?")
        params.append(time_from)

    time_to = request.args.get("time_to", "").strip()
    if time_to:
        conditions.append("timestamp <= ?")
        params.append(time_to)

    flagged = request.args.get("flagged", "").strip()
    if flagged == "1":
        conditions.append("security_flags != ''")
    elif flagged:
        conditions.append("security_flags LIKE ?")
        params.append(f"%{flagged}%")

    search = request.args.get("search", "").strip()
    if search:
        conditions.append("message_preview LIKE ?")
        params.append(f"%{search}%")

    # EXCLUDE filters
    exclude_proc = request.args.get("exclude_process", "").strip()
    if exclude_proc:
        procs = [p.strip() for p in exclude_proc.split(",") if p.strip()]
        conditions.append(f"process_name NOT IN ({','.join('?' * len(procs))})")
        params.extend(procs)

    exclude_eid = request.args.get("exclude_eid", "").strip()
    if exclude_eid:
        eids = [e.strip() for e in exclude_eid.split(",") if e.strip()]
        conditions.append(f"event_id NOT IN ({','.join('?' * len(eids))})")
        params.extend(eids)

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    return where, params


def get_sort():
    sort_by = request.args.get("sort_by", "timestamp").strip()
    sort_dir = request.args.get("sort_dir", "desc").strip().upper()
    if sort_by not in VALID_SORT_COLS:
        sort_by = "timestamp"
    if sort_dir not in ("ASC", "DESC"):
        sort_dir = "DESC"
    return f"ORDER BY {sort_by} {sort_dir}"


# --- Routes ---

@app.route("/")
def index():
    return send_file(VIEWER_HTML, mimetype="text/html")


@app.route("/api/stats")
def api_stats():
    return Response(orjson.dumps(get_stats()), mimetype="application/json")


@app.route("/api/filter_options")
def api_filter_options():
    return Response(orjson.dumps(get_filter_options()), mimetype="application/json")


@app.route("/api/logs")
def api_logs():
    where, params = build_where()
    order = get_sort()
    page = max(1, int(request.args.get("page", 1)))
    page_size = min(500, max(10, int(request.args.get("page_size", 100))))
    offset_val = (page - 1) * page_size

    total = DB.execute(f"SELECT COUNT(*) FROM logs {where}", params).fetchone()[0]
    rows = DB.execute(
        f"SELECT id, timestamp, hostname, dataset, log_level, event_id, "
        f"process_name, agent_name, message_preview, security_flags "
        f"FROM logs {where} {order} LIMIT ? OFFSET ?",
        params + [page_size, offset_val]).fetchall()

    results = []
    for r in rows:
        results.append({
            "id": r[0], "timestamp": r[1], "hostname": r[2],
            "dataset": r[3], "log_level": r[4], "event_id": r[5],
            "event_label": SYSMON_EVENTS.get(r[5], ""),
            "process_name": r[6], "agent_name": r[7],
            "message_preview": r[8], "security_flags": r[9] or "",
        })

    return Response(orjson.dumps({
        "total": total, "page": page, "page_size": page_size,
        "total_pages": max(1, -(-total // page_size)), "results": results,
    }), mimetype="application/json")


@app.route("/api/log/<int:log_id>")
def api_log_detail(log_id):
    row = DB.execute("SELECT byte_offset, security_flags FROM logs WHERE id = ?", (log_id,)).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    byte_offset, flags = row[0], row[1] or ""
    with open(DATA_FILE, "rb") as f:
        f.seek(byte_offset)
        line = f.readline()
        rec = orjson.loads(line)
    source = rec.get("_source", rec)
    source["_security_flags"] = flags.split(",") if flags else []
    return Response(orjson.dumps(source), mimetype="application/json")


@app.route("/api/export")
def api_export():
    where, params = build_where()
    order = get_sort()
    total = DB.execute(f"SELECT COUNT(*) FROM logs {where}", params).fetchone()[0]
    if total > 100000:
        return jsonify({"error": f"Too many results ({total:,}). Apply filters to reduce below 100,000."}), 400

    sql = (f"SELECT timestamp, hostname, dataset, log_level, event_id, "
           f"process_name, security_flags, message_preview FROM logs {where} {order}")

    def generate():
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["timestamp", "hostname", "dataset", "log_level", "event_id",
                         "process_name", "security_flags", "message"])
        yield output.getvalue()
        output.seek(0)
        output.truncate(0)
        cursor = DB.execute(sql, params)
        while True:
            rows = cursor.fetchmany(1000)
            if not rows:
                break
            for r in rows:
                writer.writerow(r)
            yield output.getvalue()
            output.seek(0)
            output.truncate(0)

    return Response(generate(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=siem_export_filtered.csv"})


# --- Beaconing/C2 Analysis ---

@app.route("/api/beaconing")
def api_beaconing():
    """Analyze network connections for beaconing patterns."""
    min_count = max(2, int(request.args.get("min_count", 3)))
    process_filter = request.args.get("process_image", "").strip()
    dst_filter = request.args.get("dst_ip", "").strip()

    conditions = ["1=1"]
    params = []
    if process_filter:
        conditions.append("process_image LIKE ?")
        params.append(f"%{process_filter}%")
    if dst_filter:
        conditions.append("dst_ip = ?")
        params.append(dst_filter)

    where = " AND ".join(conditions)

    rows = DB.execute(
        f"SELECT process_image, dst_ip, dst_port, "
        f"GROUP_CONCAT(timestamp, '|') as times, COUNT(*) as cnt, "
        f"MIN(timestamp) as first_seen, MAX(timestamp) as last_seen "
        f"FROM network_events WHERE {where} "
        f"GROUP BY process_image, dst_ip, dst_port "
        f"HAVING cnt >= ? ORDER BY cnt DESC LIMIT 200",
        params + [min_count]
    ).fetchall()

    results = []
    for r in rows:
        proc, dst_ip, dst_port, times_str, cnt, first_seen, last_seen = r
        # Compute intervals and jitter
        timestamps = sorted(times_str.split("|"))
        intervals = []
        for i in range(1, len(timestamps)):
            try:
                t1 = timestamps[i - 1]
                t2 = timestamps[i]
                # Parse ISO timestamps to seconds
                from datetime import datetime
                d1 = datetime.fromisoformat(t1.replace("Z", "+00:00"))
                d2 = datetime.fromisoformat(t2.replace("Z", "+00:00"))
                delta = (d2 - d1).total_seconds()
                if delta > 0:
                    intervals.append(delta)
            except Exception:
                continue

        avg_interval = statistics.mean(intervals) if intervals else 0
        jitter = statistics.stdev(intervals) if len(intervals) >= 2 else 0
        # Beaconing score: high count + low jitter relative to interval = suspicious
        if avg_interval > 0 and cnt >= 3:
            cv = jitter / avg_interval if avg_interval > 0 else 1.0  # coefficient of variation
            score = round((cnt / max(1, cv * 10)) * (1 if avg_interval < 300 else 0.5), 1)
        else:
            score = 0

        results.append({
            "process_image": proc, "dst_ip": dst_ip, "dst_port": dst_port,
            "count": cnt, "first_seen": first_seen, "last_seen": last_seen,
            "avg_interval": round(avg_interval, 1),
            "jitter": round(jitter, 1),
            "score": score,
        })

    # Sort by score desc
    results.sort(key=lambda x: -x["score"])
    return Response(orjson.dumps({"results": results}), mimetype="application/json")


@app.route("/api/beaconing/timeline")
def api_beaconing_timeline():
    """Get timestamps for a specific connection tuple."""
    proc = request.args.get("process_image", "").strip()
    dst_ip = request.args.get("dst_ip", "").strip()
    dst_port = request.args.get("dst_port", "").strip()
    if not (proc and dst_ip and dst_port):
        return jsonify({"error": "process_image, dst_ip, dst_port required"}), 400

    rows = DB.execute(
        "SELECT timestamp FROM network_events "
        "WHERE process_image = ? AND dst_ip = ? AND dst_port = ? ORDER BY timestamp",
        (proc, dst_ip, dst_port)
    ).fetchall()

    timestamps = [r[0] for r in rows]
    intervals = []
    for i in range(1, len(timestamps)):
        try:
            from datetime import datetime
            d1 = datetime.fromisoformat(timestamps[i - 1].replace("Z", "+00:00"))
            d2 = datetime.fromisoformat(timestamps[i].replace("Z", "+00:00"))
            intervals.append(round((d2 - d1).total_seconds(), 1))
        except Exception:
            intervals.append(0)

    return Response(orjson.dumps({
        "timestamps": timestamps, "intervals": intervals,
    }), mimetype="application/json")


# --- Lateral Movement ---

@app.route("/api/lateral")
def api_lateral():
    """Get lateral movement edges from logon events."""
    logon_type = request.args.get("logon_type", "").strip()
    user = request.args.get("user", "").strip()
    time_from = request.args.get("time_from", "").strip()
    time_to = request.args.get("time_to", "").strip()

    conditions = []
    params = []
    if logon_type:
        types = [t.strip() for t in logon_type.split(",") if t.strip()]
        conditions.append(f"l.logon_type IN ({','.join('?' * len(types))})")
        params.extend(types)
    if user:
        conditions.append("l.target_user LIKE ?")
        params.append(f"%{user}%")
    if time_from:
        conditions.append("l.timestamp >= ?")
        params.append(time_from)
    if time_to:
        conditions.append("l.timestamp <= ?")
        params.append(time_to)

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    # Get edges with IP resolution
    rows = DB.execute(
        f"SELECT l.source_ip, l.target_host, l.target_user, l.target_domain, "
        f"l.logon_type, l.auth_package, l.source_workstation, "
        f"COUNT(*) as cnt, MIN(l.timestamp) as first_seen, MAX(l.timestamp) as last_seen, "
        f"h.hostname as source_hostname "
        f"FROM logon_events l "
        f"LEFT JOIN host_ips h ON l.source_ip = h.ip "
        f"{where} "
        f"GROUP BY l.source_ip, l.target_host, l.target_user, l.logon_type "
        f"ORDER BY cnt DESC LIMIT 500",
        params
    ).fetchall()

    edges = []
    for r in rows:
        src_ip, target_host, target_user, target_domain, lt, auth, src_ws, cnt, first, last, src_host = r
        source = src_host or src_ws or src_ip or "unknown"
        edges.append({
            "source_host": source, "source_ip": src_ip or "",
            "target_host": target_host, "target_user": target_user,
            "target_domain": target_domain or "", "logon_type": lt,
            "logon_type_label": LOGON_TYPES.get(lt, lt),
            "auth_package": auth or "", "count": cnt,
            "first_seen": first, "last_seen": last,
        })

    return Response(orjson.dumps({"edges": edges}), mimetype="application/json")


@app.route("/api/lateral/timeline")
def api_lateral_timeline():
    """Chronological lateral movement events."""
    logon_type = request.args.get("logon_type", "").strip()
    user = request.args.get("user", "").strip()

    conditions = []
    params = []
    if logon_type:
        types = [t.strip() for t in logon_type.split(",") if t.strip()]
        conditions.append(f"l.logon_type IN ({','.join('?' * len(types))})")
        params.extend(types)
    if user:
        conditions.append("l.target_user LIKE ?")
        params.append(f"%{user}%")

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    rows = DB.execute(
        f"SELECT l.timestamp, l.source_ip, l.target_host, l.target_user, "
        f"l.logon_type, h.hostname as source_hostname, l.source_workstation "
        f"FROM logon_events l "
        f"LEFT JOIN host_ips h ON l.source_ip = h.ip "
        f"{where} ORDER BY l.timestamp LIMIT 2000",
        params
    ).fetchall()

    events = []
    for r in rows:
        ts, src_ip, tgt, user, lt, src_host, src_ws = r
        events.append({
            "timestamp": ts,
            "source": src_host or src_ws or src_ip or "?",
            "target": tgt, "user": user, "logon_type": lt,
            "logon_type_label": LOGON_TYPES.get(lt, lt),
        })

    return Response(orjson.dumps({"events": events}), mimetype="application/json")


# --- Process Tree ---

@app.route("/api/process/search")
def api_process_search():
    """Search for processes by hostname + image/commandline."""
    hostname = request.args.get("hostname", "").strip()
    image = request.args.get("image", "").strip()
    commandline = request.args.get("commandline", "").strip()

    conditions = []
    params = []
    if hostname:
        conditions.append("hostname = ?")
        params.append(hostname)
    if image:
        conditions.append("image LIKE ?")
        params.append(f"%{image}%")
    if commandline:
        conditions.append("commandline LIKE ?")
        params.append(f"%{commandline}%")

    if not conditions:
        return jsonify({"error": "Provide hostname, image, or commandline"}), 400

    where = "WHERE " + " AND ".join(conditions)
    rows = DB.execute(
        f"SELECT id, log_id, timestamp, hostname, process_guid, parent_guid, "
        f"pid, ppid, image, commandline, user "
        f"FROM process_creates {where} ORDER BY timestamp DESC LIMIT 100",
        params
    ).fetchall()

    results = []
    for r in rows:
        results.append({
            "id": r[0], "log_id": r[1], "timestamp": r[2], "hostname": r[3],
            "process_guid": r[4], "parent_guid": r[5], "pid": r[6], "ppid": r[7],
            "image": r[8], "commandline": r[9], "user": r[10],
        })
    return Response(orjson.dumps({"results": results}), mimetype="application/json")


@app.route("/api/process/tree")
def api_process_tree():
    """Build process tree: parent context + selected process + all descendants.

    Shows the direct parent as context, then the selected process with its
    full downstream tree - all children, grandchildren, etc with their
    activities interleaved chronologically.
    """
    hostname = request.args.get("hostname", "").strip()
    guid = request.args.get("process_guid", "").strip()

    if not hostname or not guid:
        return jsonify({"error": "hostname and process_guid required"}), 400

    # 1. Find the target process
    target = DB.execute(
        "SELECT * FROM process_creates WHERE process_guid = ? AND hostname = ?",
        (guid, hostname)
    ).fetchone()
    if not target:
        return jsonify({"error": "Process not found"}), 404

    # 2. Get direct parent for context (just one level up)
    parent_info = None
    if target["parent_guid"]:
        parent = DB.execute(
            "SELECT id, log_id, timestamp, process_guid, pid, ppid, image, commandline, user "
            "FROM process_creates WHERE process_guid = ? AND hostname = ? LIMIT 1",
            (target["parent_guid"], hostname)
        ).fetchone()
        if parent:
            parent_info = {
                "log_id": parent[1], "timestamp": parent[2],
                "process_guid": parent[3], "pid": parent[4], "ppid": parent[5],
                "image": parent[6], "commandline": parent[7], "user": parent[8],
            }

    # 3. Build full downstream tree from the target
    def build_node(proc_guid, depth=0):
        proc = DB.execute(
            "SELECT id, log_id, timestamp, hostname, process_guid, parent_guid, "
            "pid, ppid, image, commandline, parent_image, parent_commandline, user, hashes "
            "FROM process_creates WHERE process_guid = ? AND hostname = ? LIMIT 1",
            (proc_guid, hostname)
        ).fetchone()

        if not proc:
            return None

        node = {
            "id": proc[0], "log_id": proc[1], "timestamp": proc[2],
            "hostname": proc[3], "process_guid": proc[4], "parent_guid": proc[5],
            "pid": proc[6], "ppid": proc[7],
            "image": proc[8], "commandline": proc[9],
            "parent_image": proc[10], "parent_commandline": proc[11],
            "user": proc[12], "hashes": proc[13],
            "is_target": proc_guid == guid,
            "timeline": [],
        }

        if depth > 15:
            return node

        # Get direct children
        children = DB.execute(
            "SELECT process_guid, timestamp FROM process_creates "
            "WHERE parent_guid = ? AND hostname = ? ORDER BY timestamp",
            (proc_guid, hostname)
        ).fetchall()
        child_list = [(c[0], c[1]) for c in children]

        # Get ALL activity — no cap, we group them to keep response small
        activities = DB.execute(
            "SELECT log_id, timestamp, event_id, action_type, summary "
            "FROM process_activity WHERE process_guid = ? AND hostname = ? "
            "ORDER BY timestamp",
            (proc_guid, hostname)
        ).fetchall()
        act_list = [(a[0], a[1], a[2], a[3], a[4]) for a in activities]

        # Group consecutive identical activities (same action_type + summary)
        # into collapsed groups with count, first/last timestamps, first/last log_ids
        grouped_acts = []
        i = 0
        while i < len(act_list):
            a = act_list[i]
            key = (a[3], a[4])  # (action_type, summary)
            group_start = i
            while i < len(act_list) and (act_list[i][3], act_list[i][4]) == key:
                i += 1
            count = i - group_start
            first = act_list[group_start]
            last = act_list[i - 1]
            if count == 1:
                grouped_acts.append({
                    "log_id": first[0], "timestamp": first[1],
                    "event_id": first[2], "action": first[3], "summary": first[4],
                })
            else:
                grouped_acts.append({
                    "log_id": first[0], "timestamp": first[1],
                    "event_id": first[2], "action": first[3], "summary": first[4],
                    "count": count,
                    "last_timestamp": last[1], "last_log_id": last[0],
                })

        # Merge children and grouped activities chronologically
        ci = 0
        ai = 0
        while ci < len(child_list) or ai < len(grouped_acts):
            cts = child_list[ci][1] if ci < len(child_list) else "9999"
            ats = grouped_acts[ai]["timestamp"] if ai < len(grouped_acts) else "9999"

            if ats <= cts and ai < len(grouped_acts):
                entry = grouped_acts[ai]
                entry["type"] = "activity"
                node["timeline"].append(entry)
                ai += 1
            elif ci < len(child_list):
                child_node = build_node(child_list[ci][0], depth + 1)
                if child_node:
                    node["timeline"].append({
                        "type": "child", "timestamp": child_list[ci][1],
                        "node": child_node,
                    })
                ci += 1
            else:
                break

        node["total_activities"] = len(act_list)
        return node

    tree = build_node(guid)
    return Response(orjson.dumps({
        "parent": parent_info,
        "tree": tree,
    }), mimetype="application/json")


def main():
    global DB, DATA_FILE, VIEWER_HTML

    parser = argparse.ArgumentParser(description="LogLite - Lightweight SIEM Log Viewer")
    parser.add_argument("--file", default=None, help="Path to Siem_Export.json")
    parser.add_argument("--port", type=int, default=8080, help="Server port")
    parser.add_argument("--no-cache", action="store_true", help="Don't cache SQLite to disk")
    args = parser.parse_args()

    script_dir = Path(__file__).parent
    DATA_FILE = args.file or str(script_dir / "Siem_Export.json")
    VIEWER_HTML = str(script_dir / "siem_viewer.html")

    if not os.path.exists(DATA_FILE):
        print(f"Error: {DATA_FILE} not found")
        sys.exit(1)
    if not os.path.exists(VIEWER_HTML):
        print(f"Error: {VIEWER_HTML} not found")
        sys.exit(1)

    # Versioned DB path - old .db files preserved
    db_path = None if args.no_cache else str(Path(DATA_FILE).with_suffix(f".v{DB_SCHEMA_VERSION}.db"))

    DB, count = build_index(DATA_FILE, db_path)

    print(f"\n  Open http://localhost:{args.port} in your browser.\n")
    app.run(host="127.0.0.1", port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
