"""8 detection rules from the spec. Each returns a finding dict or None.
Finding = {check_id, title, severity, score, details}
Pure functions -> easy to unit test. Read-only, no auto-remediation.
"""
from collections import defaultdict
from datetime import datetime, timedelta
from config import CONFIG


def _dt(e):
    return e.get("_dt")


def check_failed_logins(audit):
    """Repeated failed logins: >= N Event 4625 for same account/IP within window."""
    n = CONFIG["brute_force_threshold"]
    window = timedelta(minutes=CONFIG["brute_force_window_min"])
    fails = sorted([e for e in audit["events"] if e["event_id"] == 4625 and _dt(e)],
                   key=lambda x: x["_dt"])
    by_key = defaultdict(list)
    for e in fails:
        by_key[(e["account"] or "unknown", e["source_ip"] or "-")].append(e)
    worst = None
    for key, lst in by_key.items():
        for i in range(len(lst)):
            j = i
            while j < len(lst) and lst[j]["_dt"] - lst[i]["_dt"] <= window:
                j += 1
            count = j - i
            if count >= n and (worst is None or count > worst[1]):
                worst = (key, count, lst[i]["_dt"], lst[j - 1]["_dt"])
    if worst:
        (acct, ip), count, t0, t1 = worst
        return {"check_id": "failed_logins", "title": f"Repeated failed logins for '{acct}'",
                "severity": "High" if count < 15 else "Critical", "score": min(95, 60 + count * 2),
                "details": (f"{count} failed logons (Event 4625) for account '{acct}' from {ip} "
                            f"between {t0} and {t1} ({CONFIG['brute_force_window_min']}-min window, "
                            f"threshold {n}). Possible brute-force / password spraying.")}
    return None


def check_firewall(audit):
    profiles = audit.get("firewall") or []
    disabled = []
    for p in profiles:
        enabled = str(p.get("Enabled", "")).lower()
        if enabled in ("false", "0", "no"):
            disabled.append(p.get("Name", "profile"))
    if disabled:
        return {"check_id": "firewall", "title": "Windows Defender Firewall disabled",
                "severity": "High", "score": 85,
                "details": f"Firewall disabled for profile(s): {', '.join(disabled)}. Host is exposed to lateral movement."}
    if not profiles:
        return {"check_id": "firewall", "title": "Firewall status unknown",
                "severity": "Low", "score": 20,
                "details": "No firewall profile data in collector output. Run collector as Administrator."}
    return None


def _password_policy_fields(audit):
    pp = audit.get("password_policy") or {}
    # collector may give parsed fields or raw `net accounts` text
    if isinstance(pp, dict) and "min_length" in pp:
        return pp
    raw = pp.get("raw", "") if isinstance(pp, dict) else str(pp)
    import re
    def num(pat):
        m = re.search(pat, raw, re.I)
        return int(m.group(1)) if m else None
    return {
        "min_length": num(r"minimum\w* password\w* length\D+(\d+)") or num(r"Length\D+(\d+)"),
        "max_age": num(r"Maximum password age\D+(\d+)"),
        "lockout_threshold": num(r"Lockout threshold\D+(\d+)") if "Lockout threshold" in raw else (0 if "Never" in raw else None),
        "complexity": None,
        "raw": raw,
    }


def check_password_policy(audit):
    pp = _password_policy_fields(audit)
    issues = []
    ml = pp.get("min_length")
    ma = pp.get("max_age")
    lt = pp.get("lockout_threshold")
    if ml is not None and ml < CONFIG["min_password_length"]:
        issues.append(f"minimum length {ml} < {CONFIG['min_password_length']}")
    if ma is not None and ma > CONFIG["max_password_age_days"]:
        issues.append(f"max age {ma}d > {CONFIG['max_password_age_days']}d")
    if lt == 0 or (lt is None and pp.get("raw") and "Never" in str(pp.get("raw"))):
        issues.append("no lockout threshold (allows unlimited guesses)")
    # if collector gave nothing parsable, check explicit weak flags in sample format
    if pp.get("weak"):
        issues.append(str(pp["weak"]))
    if issues:
        return {"check_id": "password_policy", "title": "Weak password / lockout policy",
                "severity": "Medium", "score": 55,
                "details": "Weak policy: " + "; ".join(issues) + "."}
    return None


def check_inactive_users(audit):
    from collectors.collector import _parse_time
    days = CONFIG["inactive_days"]
    now = datetime.now().astimezone()
    stale = []
    for u in audit.get("users") or []:
        name = u.get("Name") or u.get("name") or "?"
        enabled = str(u.get("Enabled", u.get("enabled", True))).lower() not in ("false", "0", "no")
        ldt = _parse_time(u.get("LastLogon") or u.get("last_logon"))
        raw_last = u.get("LastLogon") or u.get("last_logon")
        if isinstance(raw_last, dict):
            raw_last = raw_last.get("DateTime") or raw_last.get("value")
        if enabled and (ldt is None or (now - ldt).days > days):
            stale.append("%s (last logon %s)" % (name, raw_last or "never"))
    if stale:
        return {"check_id": "inactive_users", "title": f"{len(stale)} inactive yet enabled account(s)",
                "severity": "Medium", "score": 50,
                "details": f"Enabled accounts with no logon for > {days}d: " + "; ".join(stale[:10]) + "."}
    return None


def check_unusual_hours(audit):
    s, e_ = CONFIG["business_hours_start"], CONFIG["business_hours_end"]
    odd = [x for x in audit["events"]
           if x["event_id"] == 4624 and _dt(x)
           and (_dt(x).hour < s or _dt(x).hour >= e_ or _dt(x).weekday() >= 5)]
    if odd:
        accts = sorted({f"{x['account']}@{x['_dt']:%Y-%m-%d %H:%M}" for x in odd[:10]})
        return {"check_id": "unusual_hours", "title": f"{len(odd)} logon(s) outside business hours",
                "severity": "Medium", "score": 45,
                "details": f"Successful logons (4624) outside {s:02d}:00–{e_:02d}:00 or on weekends: " + "; ".join(accts) + "."}
    return None


def check_outdated_system(audit):
    from collectors.collector import _parse_time
    osinfo = audit.get("os") or {}
    hotfixes = audit.get("hotfixes") or []
    notes = []
    try:
        build = int(str(osinfo.get("BuildNumber", osinfo.get("build", ""))).strip())
    except (TypeError, ValueError):
        build = None
    if build and build < 17763:  # older than Server 2019 RTM
        notes.append(f"OS build {build} predates Server 2019 (17763)")
    if osinfo.get("outdated"):
        notes.append(str(osinfo["outdated"]))
    if hotfixes:
        dates = [_parse_time(h.get("InstalledOn", h.get("installed_on", ""))) for h in hotfixes]
        dates = [d for d in dates if d]
        if dates:
            newest = max(dates)
            age = (datetime.now().astimezone() - newest).days
            if age > CONFIG["max_hotfix_age_days"]:
                notes.append(f"newest hotfix {age}d old (> {CONFIG['max_hotfix_age_days']}d)")
    if audit.get("missing_updates"):
        notes.append(f"missing updates: {audit['missing_updates']}")
    if notes:
        return {"check_id": "outdated", "title": "Outdated system / missing patches",
                "severity": "Medium", "score": 60, "details": "Outdated: " + "; ".join(notes) + "."}
    return None


def check_privileges(audit):
    max_admins = CONFIG["expected_admin_max"]
    for g in audit.get("groups") or []:
        name = g.get("group", "")
        members = g.get("members") or []
        if name in CONFIG["privileged_groups"] and len(members) > max_admins:
            return {"check_id": "privileges", "title": f"Excessive privileges in '{name}'",
                    "severity": "High", "score": 75,
                    "details": f"'{name}' has {len(members)} members (expected ≤ {max_admins}): " + ", ".join(members[:12]) + "."}
    return None


def check_missing_updates(audit):
    # normalize() always sets BOTH keys (possibly to None), so `or` is required —
    # dict.get(key, default) would never fall back when the key exists as None.
    pending = audit.get("pending_updates") or audit.get("missing_updates")
    if pending:
        n = pending if isinstance(pending, int) else len(pending) if isinstance(pending, list) else 1
        detail = pending if isinstance(pending, str) else f"{n} update(s) pending: {pending}"
        return {"check_id": "missing_updates", "title": "Missing security updates",
                "severity": "High", "score": 70, "details": str(detail)}
    # infer from hotfix age handled in outdated; no double-count if no explicit data
    return None


ALL_CHECKS = [check_failed_logins, check_firewall, check_password_policy,
              check_inactive_users, check_unusual_hours, check_outdated_system,
              check_privileges, check_missing_updates]


def run_all(audit):
    findings = []
    for fn in ALL_CHECKS:
        try:
            r = fn(audit)
        except Exception as exc:  # a broken check must not kill the audit
            r = {"check_id": fn.__name__, "title": "Check error", "severity": "Low",
                 "score": 10, "details": f"{fn.__name__} failed: {exc}"}
        if r:
            findings.append(r)
    return findings
