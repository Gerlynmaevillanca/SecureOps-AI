"""Normalizer: collector JSON (PS script output, or sample) -> canonical dict.
Canonical audit = {hostname, os, hotfixes, firewall, password_policy, users, groups, events}
Events = [{event_id, time, account, source_ip, logon_type}]
Never collects passwords — only metadata (names, timestamps, policy settings).
"""
from datetime import datetime


def _parse_time(v):
    if not v:
        return None
    # PowerShell /Date(123456789)/ format (from Get-HotFix / Win32 dates via ConvertTo-Json)
    if isinstance(v, dict):
        v = v.get("DateTime") or v.get("value") or ""
    s = str(v).strip()
    import re
    m = re.search(r"/Date\((-?\d+)([+-]\d{4})?\)/", s)
    if m:
        try:
            from datetime import timezone
            ms = int(m.group(1))
            return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).astimezone()
        except Exception:
            pass
    try:
        # handles "2026-10-0X..." ISO and common variants
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.astimezone()  # never naive: mixed tz breaks arithmetic
    except Exception:
        pass
    # "Wednesday, 14 October 2026 12:00:00 am" style from PS DateTime rendering
    for fmt in ("%A, %d %B %Y %I:%M:%S %p", "%A, %d %B %Y %H:%M:%S",
                "%m/%d/%Y %I:%M:%S %p", "%Y-%m-%d %H:%M:%S",
                "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).astimezone()
        except Exception:
            continue
    return None


def normalize(raw: dict) -> dict:
    raw = raw or {}
    events = []
    for e in raw.get("events", []) or []:
        events.append({
            "event_id": int(e.get("event_id") or e.get("Id") or 0),
            "time": str(e.get("time") or e.get("TimeCreated") or ""),
            "account": str(e.get("account") or e.get("TargetUserName") or "").strip(),
            "source_ip": str(e.get("source_ip") or e.get("IpAddress") or "-").strip(),
            "logon_type": str(e.get("logon_type") or e.get("LogonType") or ""),
            "_dt": _parse_time(e.get("time") or e.get("TimeCreated")),
        })
    return {
        "hostname": raw.get("hostname", "unknown"),
        "collected_at": raw.get("collected_at", ""),
        "os": raw.get("os") or {},
        "hotfixes": raw.get("hotfixes") or [],
        "firewall": raw.get("firewall") or [],
        "password_policy": raw.get("password_policy") or {},
        "users": raw.get("users") or [],
        "groups": raw.get("groups") or [],
        "events": events,
        "missing_updates": raw.get("missing_updates"),
        "pending_updates": raw.get("pending_updates"),
    }
