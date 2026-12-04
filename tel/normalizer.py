"""Log parsing, normalization, and import pipeline for the tamper-evident logging system."""

import re

from tel.canonical import TS_FORMATS, normalize_timestamp

VALID_FORMATS = tuple(TS_FORMATS.keys()) + ("auto",)

# Compiled regex patterns for supported log formats
ssh_auth = re.compile(
    r'(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'\S+:\s+'
    r'(Failed|Accepted)\s+'
    r'password for\s+'
    r'(\S+)\s+'
    r'from\s+(\S+)'
)

windows_event = re.compile(
    r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s+'
    r'(\w+)\s+'
    r'(\w+)\s+'
    r'(.*)'
)

apache_access = re.compile(
    r'(\S+)\s+'
    r'\S+\s+'
    r'(\S+)\s+'
    r'\[(.+?)\]\s+'
    r'"(\S+)\s+(\S+)\s+\S+"\s+'
    r'(\d+)'
)

apache_error = re.compile(
    r'\[(\w{3}\s+\w{3}\s+\d+\s+\d+:\d+:\d+\s+\d{4})\]\s+'
    r'\[(\w+)\]\s+'
    r'(.*)'
)

linux_syslog = re.compile(
    r'(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'(\S+):\s+'
    r'(.*)'
)

macos_log = re.compile(
    r'(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'(\S+):\s+'
    r'(.*)'
)


def _parse_ssh(raw_line):
    """Parse an OpenSSH auth log line, falling back to syslog-style SSH_EVENT."""
    match = ssh_auth.search(raw_line)
    if match:
        event_type = "FAILED_LOGIN" if match.group(2) == "Failed" else "LOGIN"
        description = f"{match.group(2)} password for '{match.group(3)}' from {match.group(4)}"
        return {
            "source": "ssh",
            "ts_raw": match.group(1),
            "event_type": event_type,
            "description": description,
        }
    match = linux_syslog.search(raw_line)
    if match:
        process = match.group(2)
        message = match.group(3).strip()
        return {
            "source": "ssh",
            "ts_raw": match.group(1),
            "event_type": "SSH_EVENT",
            "description": f"{process}: {message}",
        }
    return None


def _parse_windows(raw_line):
    """Parse a Windows CBS/component log line."""
    match = windows_event.search(raw_line)
    if not match:
        return None
    level = match.group(2)
    service = match.group(3)
    message = match.group(4).strip()
    if level.lower() == "error":
        event_type = "WINDOWS_ERROR"
    elif level.lower() == "warning":
        event_type = "WINDOWS_WARNING"
    else:
        event_type = "WINDOWS_INFO"
    description = f"{service} [{level}]: {message}"
    return {
        "source": "windows",
        "ts_raw": match.group(1),
        "event_type": event_type,
        "description": description,
    }


def _parse_apache_access(raw_line):
    """Parse an Apache HTTP access log line."""
    match = apache_access.search(raw_line)
    if not match:
        return None
    event_type = "WEB_ACCESS" if match.group(6) == "200" else "ERROR"
    description = (
        f"{match.group(4)} {match.group(5)} by {match.group(2)} "
        f"from {match.group(1)} - HTTP {match.group(6)}"
    )
    return {
        "source": "apache_access",
        "ts_raw": match.group(3),
        "event_type": event_type,
        "description": description,
    }


def _parse_apache_error(raw_line):
    """Parse an Apache HTTP error log line."""
    match = apache_error.search(raw_line)
    if not match:
        return None
    level = match.group(2)
    message = match.group(3).strip()
    event_type = "APACHE_ERROR" if level.lower() == "error" else "APACHE_NOTICE"
    description = f"[{level}] {message}"
    return {
        "source": "apache_error",
        "ts_raw": match.group(1),
        "event_type": event_type,
        "description": description,
    }


def _parse_linux(raw_line):
    """Parse a Linux syslog line."""
    match = linux_syslog.search(raw_line)
    if not match:
        return None
    service = match.group(2)
    message = match.group(3).strip()
    event_type = "SUDO" if "sudo" in service.lower() else "SYSTEM_EVENT"
    description = f"{service}: {message}"
    return {
        "source": "linux",
        "ts_raw": match.group(1),
        "event_type": event_type,
        "description": description,
    }


def _parse_macos(raw_line):
    """Parse a macOS system log line."""
    match = macos_log.search(raw_line)
    if not match:
        return None
    process = match.group(2)
    message = match.group(3).strip()
    if "kernel" in process.lower():
        event_type = "MACOS_KERNEL"
    elif "sudo" in process.lower():
        event_type = "MACOS_SUDO"
    else:
        event_type = "MACOS_SYSTEM"
    description = f"{process}: {message}"
    return {
        "source": "macos",
        "ts_raw": match.group(1),
        "event_type": event_type,
        "description": description,
    }


_PARSERS = {
    "ssh": _parse_ssh,
    "windows": _parse_windows,
    "apache_access": _parse_apache_access,
    "apache_error": _parse_apache_error,
    "linux": _parse_linux,
    "macos": _parse_macos,
}

_AUTO_ORDER = ("ssh", "windows", "apache_access", "apache_error", "linux", "macos")


def parse_log(raw_line, source_hint="auto"):
    """Parse a single log line using source_hint, falling back to UNPARSED."""
    if source_hint not in VALID_FORMATS:
        raise ValueError(f"Unknown source_hint '{source_hint}'. Must be one of {VALID_FORMATS}")

    line = raw_line.replace("\r", "").rstrip()

    if source_hint == "auto":
        for fmt in _AUTO_ORDER:
            result = _PARSERS[fmt](line)
            if result is not None:
                return result
    else:
        result = _PARSERS[source_hint](line)
        if result is not None:
            return result

    return {
        "source": source_hint,
        "ts": None,
        "ts_raw": "",
        "event_type": "UNPARSED",
        "description": line,
    }


def normalize(parsed, year=None):
    """Normalize a parsed log dict into fields ready for canonicalization and storage."""
    if parsed["event_type"] == "UNPARSED":
        return {
            "ts": None,
            "ts_raw": "",
            "year_assumed": None,
            "event_type": "UNPARSED",
            "description": parsed["description"],
            "source": parsed["source"],
        }

    source = parsed["source"]
    ts_raw = parsed["ts_raw"]
    _, needs_year = TS_FORMATS[source]
    ts = normalize_timestamp(ts_raw, source, year=year)
    year_assumed = year if needs_year else None

    return {
        "ts": ts,
        "ts_raw": ts_raw,
        "year_assumed": year_assumed,
        "event_type": parsed["event_type"].upper(),
        "description": parsed["description"].strip(),
        "source": source,
    }


def ask_year():
    """Prompt the user for a 4-digit year, returning None for blank or raising ValueError."""
    raw = input("Year these logs were recorded (blank if timestamps include it): ").strip()
    if raw == "":
        return None
    if len(raw) == 4 and raw.isdigit():
        return int(raw)
    raise ValueError(f"Invalid year '{raw}': expected a 4-digit year or blank")


def import_logs(filepath, conn, key, append_fn, source_hint="auto", year=None, verbose=True):
    """Import all non-empty lines from filepath into the v2 log chain via append_fn."""
    if source_hint not in VALID_FORMATS:
        raise ValueError(f"Unknown format '{source_hint}'. Must be one of {VALID_FORMATS}")

    if source_hint != "auto":
        _, needs_year = TS_FORMATS[source_hint]
        if needs_year and year is None:
            raise ValueError(f"Format '{source_hint}' requires a year; aborting import before writing.")

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    prepared = []
    unparsed_count = 0
    for raw_line in lines:
        line = raw_line.replace("\r", "").rstrip()
        if not line.strip():
            continue
        parsed = parse_log(line, source_hint=source_hint)
        norm = normalize(parsed, year=year)
        if norm["event_type"] == "UNPARSED":
            unparsed_count += 1
        prepared.append(norm)

    for entry in prepared:
        append_fn(
            conn,
            key,
            entry["ts"],
            entry["ts_raw"],
            entry["year_assumed"],
            entry["event_type"],
            entry["description"],
            entry["source"],
        )

    if verbose:
        print(f"[+] Imported {len(prepared)} entries ({unparsed_count} UNPARSED) from {filepath}")

    return {"total": len(prepared), "unparsed": unparsed_count}


def prompt_import_args():
    """Interactively prompt for file path, log format, and year if needed."""
    filepath = input("Enter log file path: ").strip()
    fmt = input(f"Enter format ({'/'.join(VALID_FORMATS)}): ").strip().lower()
    if fmt not in VALID_FORMATS:
        raise ValueError(f"Unknown format '{fmt}'")
    year = None
    if fmt == "auto" or TS_FORMATS[fmt][1]:
        year = ask_year()
    return filepath, fmt, year
