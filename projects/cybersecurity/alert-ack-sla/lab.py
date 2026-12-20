import base64
import binascii
import csv
import io
import json
import math

MAX_INPUT = 4 * 1024 * 1024

def input_text(payload, *, limit=MAX_INPUT):
    text, files = payload["text"], payload["files"]
    if not isinstance(text, str) or not isinstance(files, list):
        raise ValueError("Provide text or one UTF-8 file.")
    if text.strip() and files or len(files) > 1:
        raise ValueError("Provide either pasted text or one file, not both.")
    if files:
        entry = files[0]
        try:
            encoded = entry["base64"]
            if not isinstance(encoded, str) or len(encoded) > 4 * ((limit + 2) // 3):
                raise ValueError("Input file is too large or invalid.")
            raw = base64.b64decode(encoded, validate=True)
            if len(raw) > limit:
                raise ValueError("Input file is too large.")
            text = raw.decode("utf-8-sig")
        except (KeyError, TypeError, binascii.Error, UnicodeDecodeError):
            raise ValueError("Use a valid UTF-8 file.") from None
    if not text.strip():
        raise ValueError("Input is empty.")
    if len(text.encode("utf-8")) > limit:
        raise ValueError("Input is too large (4 MiB maximum).")
    return text.lstrip("\ufeff")


def parse_json(text, label="input"):
    def strict_object(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate object key")
            obj[key] = value
        return obj
    def reject_constant(value):
        raise ValueError("non-finite number")
    def finite_float(value):
        out = float(value)
        if not math.isfinite(out):
            raise ValueError("non-finite number")
        return out
    try:
        return json.loads(text, object_pairs_hook=strict_object, parse_constant=reject_constant, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise ValueError(f"Invalid JSON in {label}; use unique keys and finite numbers.") from None


def record_list(data, label, *, max_rows=10000):
    if not isinstance(data, list) or len(data) > max_rows or any(not isinstance(row, dict) for row in data):
        raise ValueError(f"Provide up to {max_rows} objects for {label}.")
    return data


def require_options(payload):
    options = payload["options"]
    if not isinstance(options, dict):
        raise ValueError("Options must be a JSON object.")
    return options


def json_lines(text):
    rows = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.strip():
            rows.append(parse_json(line, f"line {line_no}"))
            if len(rows) > 10000:
                raise ValueError("Use at most 10,000 input records.")
    return record_list(rows, "JSONL")


def parse_csv(text):
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        headers = next(reader, [])
        if not headers or any(not key.strip() for key in headers) or len(set(headers)) != len(headers):
            raise ValueError("CSV needs unique nonempty column names.")
        rows = []
        for line in reader:
            if not line:
                continue
            if len(line) != len(headers):
                raise ValueError(f"CSV row near line {reader.line_num} does not match the header width.")
            rows.append(dict(zip(headers, line)))
            if len(rows) > 10000:
                raise ValueError("Use at most 10,000 CSV rows.")
        return headers, rows
    except csv.Error:
        raise ValueError("Invalid CSV; check field quotes, delimiters, and maximum cell size.") from None

from datetime import datetime, timezone

INFO = {
    "title": "Alert SLA Auditor",
    "description": "Audit acknowledgement time, open queue age, and right-censored alert SLAs.",
    "input_help": "Upload/paste JSONL with one event per line, each containing event (open or ack), alert_id and timestamp (ISO 8601 with offset). Open events also need severity. Options: policy_seconds object; as_of timestamp (defaults to now).",
    "source": "https://devpost.com/software/cadify",
}

DEFAULT_POLICY = {"critical": 300, "high": 900, "medium": 3600, "low": 14400}


def instant(value, label):
    if not isinstance(value, str) or "T" not in value:
        raise ValueError(f"{label} must be an ISO 8601 timestamp with timezone.")
    try:
        ts = datetime.fromisoformat(value)
        if ts.utcoffset() is None:
            raise ValueError
        return ts.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError(f"{label} must be an ISO 8601 timestamp with timezone.") from None


def run(payload):
    info = require_options(payload)
    rows = json_lines(input_text(payload))
    policy = info.get("policy_seconds", DEFAULT_POLICY)
    if not isinstance(policy, dict) or not policy or any(
        not isinstance(k, str) or not k.strip() or type(v) is not int or not 1 <= v <= 31_536_000
        for k, v in policy.items()
    ):
        raise ValueError("policy_seconds must map severity labels to whole seconds from 1 to 31,536,000.")
    cutoff = instant(info["as_of"], "as_of") if "as_of" in info else datetime.now(timezone.utc)
    opens, acks = {}, {}
    future = 0
    for line, row in enumerate(rows, 1):
        key, kind = row.get("alert_id"), row.get("event")
        if not isinstance(key, str) or not key.strip() or len(key) > 200 or kind not in ("open", "ack"):
            raise ValueError(f"Record {line} needs a nonempty alert_id and event open or ack.")
        ts = instant(row.get("timestamp"), f"Record {line} timestamp")
        if kind == "open":
            severity = row.get("severity")
            if not isinstance(severity, str) or severity not in policy:
                raise ValueError(f"Record {line} severity is not in the SLA policy.")
        if ts > cutoff:
            future += 1
            continue
        if kind == "open":
            if key in opens:
                if opens[key] != (ts, severity):
                    raise ValueError(f"Record {line} conflicts with another opening for the same alert.")
                continue
            opens[key] = ts, severity
        else:
            acks.setdefault(key, []).append(ts)
    counts = {k: 0 for k in ("on_time", "late", "open_overdue", "open_within_target")}
    details = []
    pre_open = 0
    for key, (start, severity) in sorted(opens.items(), key=lambda item: (item[1][0], item[0])):
        valid = [ts for ts in acks.get(key, []) if ts >= start]
        pre_open += len(acks.get(key, [])) - len(valid)
        ack = min(valid) if valid else None
        target = policy[severity]
        duration = ((ack or cutoff) - start).total_seconds()
        if ack:
            status = "on_time" if duration <= target else "late"
        else:
            status = "open_within_target" if duration <= target else "open_overdue"
        counts[status] += 1
        details.append({"alert_id": key, "severity": severity, "opened_at": start.isoformat(),
                        "acked_at": ack.isoformat() if ack else None, "status": status,
                        "elapsed_seconds": duration, "target_seconds": target,
                        "right_censored": ack is None})
    decided = counts["on_time"] + counts["late"] + counts["open_overdue"]
    return {"as_of": cutoff.isoformat(), "policy_seconds": policy, "alert_counts": counts,
            "on_time_fraction_among_decided": round(counts["on_time"] / decided, 4) if decided else None,
            "unmatched_ack_events": sum(len(v) for k, v in acks.items() if k not in opens),
            "ack_events_before_open": pre_open, "events_after_cutoff": future, "alerts": details}
