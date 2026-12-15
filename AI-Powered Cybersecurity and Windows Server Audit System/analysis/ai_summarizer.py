"""AI log analysis: evidence-driven explainable summaries + optional LLM hook.

Every default summary is composed from the finding's own evidence — the real
counts, accounts, IPs, timestamps and policy values inside ``details`` — so
two different audits never show the same canned paragraph.

Runs fully offline by default. When an LLM endpoint is configured
(``OPENAI_API_KEY`` or ``OPENAI_BASE_URL`` — see ``analysis/llm_client``),
one best-effort LLM call may rewrite the summary; on any failure
(no internet, bad key, timeout) the local evidence-driven text is used
instantly. Lab-safe: no secrets in logs, no automated action advice
(read-only audit, admin approval required).
"""
import re

from analysis import llm_client
from analysis.local_ai import MITRE


def _evidence(details, pattern, default=None):
    """Pull a fact out of the rule's details string; fall back safely."""
    m = re.search(pattern, details, re.S)
    return m.groups() if m else default


def _failed_logins(details, finding):
    got = _evidence(details,
                    r"(\d+) failed logons \(Event 4625\) for account '([^']+)' "
                    r"from (\S+) between (.+?) and (.+?) \(")
    if not got:
        return (f"Credential-guessing evidence on record: {details} "
                f"Verify the source and whether any attempt later succeeded.")
    n, acct, ip, t0, t1 = got
    return (f"{n} rejected logons for '{acct}' from {ip} between {t0} and {t1} show "
            f"sustained guessing, not a one-off typo. Check whether {ip} is an expected "
            f"source for this account and whether any attempt later succeeded "
            f"(Event 4624) before acting — MITRE T1110 Brute Force.")


def _firewall(details, finding):
    got = _evidence(details, r"profile\(s\): ([^.]+)")
    if got:
        prof = got[0].strip()
        return (f"Defender Firewall is off for {prof}: services on those profiles accept "
                f"connections from any host that can reach this server. Confirm the change "
                f"was intentional, then re-enable and restrict allow rules to required "
                f"ports — MITRE T1562.001 Disable or Modify Tools.")
    return (f"Firewall state could not be verified ({details}) Re-run the collector as "
            f"Administrator so this control can be assessed.")


def _password_policy(details, finding):
    got = _evidence(details, r"Weak policy: (.+)$")
    issues = got[0].strip().rstrip(".") if got else details
    return (f"Measured policy gaps: {issues}. Each gap multiplies how many guesses an "
            f"attacker gets before lockout. Propose the GPO change, obtain approval, then "
            f"enforce — no silent edits — MITRE T1110 Brute Force.")


def _inactive_users(details, finding):
    got = _evidence(details, r"no logon for > (\d+)d: (.+)$")
    m_count = re.match(r"(\d+)", finding.get("title", ""))
    if got:
        days, names = got
        count = m_count.group(1) if m_count else str(
            len([x for x in names.split(";") if x.strip()]))
        return (f"{count} enabled account(s) idle over {days} days ({names.strip()}) are "
                f"live targets for credential reuse. Confirm owner/departure status before "
                f"any disable — admin approval required — MITRE T1078 Valid Accounts.")
    return (f"Stale-account evidence on record: {details} Confirm owners before "
            f"disabling anything.")


def _unusual_hours(details, finding):
    got = _evidence(details, r"outside (.+?) or on weekends: (.+)$")
    if got:
        window, accts = got
        return (f"Successful logons outside {window} or on weekends involve: "
                f"{accts.strip()}. Corroborate with change tickets or user confirmation "
                f"before treating as hostile — MITRE T1078 Valid Accounts.")
    return (f"Off-hours logon evidence on record: {details} Corroborate with the user or "
            f"change record before acting.")


def _outdated(details, finding):
    got = _evidence(details, r"Outdated: (.+)$")
    notes = got[0].strip().rstrip(".") if got else details
    return (f"Patch posture: {notes}. Public exploit code ships within weeks of "
            f"disclosure; schedule a maintenance window, patch test-then-prod, reboot, "
            f"verify with Get-HotFix — MITRE T1190 Exploit Public-Facing Application.")


def _privileges(details, finding):
    got = _evidence(details, r"'(.+?)' has (\d+) members \(expected ≤ (\d+)\)")
    if got:
        grp, have, exp = got
        return (f"'{grp}' holds {have} members against an expected maximum of {exp}; extra "
                f"admins turn one compromised account into domain-wide control. Review each "
                f"member and remove unjustified access only after documented approval — "
                f"MITRE T1098 Account Manipulation.")
    return (f"Privileged-group evidence on record: {details} Review membership against "
            f"least privilege before acting.")


def _missing_updates(details, finding):
    return (f"Outstanding patches: {details.rstrip('.')}. Unpatched Windows hosts are a "
            f"top initial-access path; prioritize RCE-rated KBs, install in a change "
            f"window, verify after reboot — MITRE T1190 Exploit Public-Facing Application.")


def _generic(details, finding):
    tid, tname = MITRE.get(finding.get("check_id", ""), ("—", "General"))
    return (f"Evidence on record: {details} Validate against independent sources before "
            f"acting (read-only audit, no automated changes) — MITRE {tid} {tname}.")


BUILDERS = {
    "failed_logins": _failed_logins,
    "firewall": _firewall,
    "password_policy": _password_policy,
    "inactive_users": _inactive_users,
    "unusual_hours": _unusual_hours,
    "outdated": _outdated,
    "privileges": _privileges,
    "missing_updates": _missing_updates,
}

# kept for backwards compatibility (now just the generic evidence-driven text)
GENERIC = ("Finding requires administrator review. Validate against independent sources "
           "before taking action.")


def _llm_summarize(title, details):
    """Best-effort LLM rewrite via the unified client (never raises, never hangs)."""
    return llm_client.chat([
        {"role": "system", "content": "You are a SOC assistant. Summarize the Windows "
                                      "Server finding in 2 sentences for an admin. "
                                      "No automated action advice."},
        {"role": "user", "content": f"{title}. {details}"},
    ], max_tokens=120)


def summarize(finding):
    """Evidence-driven summary for one finding.

    Offline: always returns the deterministic, evidence-quoting text.
    Online:  the LLM may rewrite it (best-effort; falls back instantly on failure).
    """
    cid = finding.get("check_id", "")
    details = finding.get("details", "") or ""
    builder = BUILDERS.get(cid, _generic)
    try:
        text = builder(details, finding)
    except Exception:
        text = _generic(details, finding)
    ai = _llm_summarize(finding.get("title", ""), details)
    return ai or text
