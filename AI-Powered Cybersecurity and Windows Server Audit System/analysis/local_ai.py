"""Offline AI engine — dynamic analysis that works with no API key (lab/VM demo).

Unlike static templates, every sentence here is computed from the actual finding
data: counts, accounts, IPs, policy fields and cross-rule correlations.

Runs fully offline by default. When an LLM endpoint is configured
(``OPENAI_API_KEY``/``OPENAI_BASE_URL`` — see ``analysis/llm_client``),
``brief()`` may hand the deterministic narrative to the LLM for a polished
rewrite; on any failure the deterministic text is returned unchanged, so the
dashboard never depends on the network.
"""
from analysis import llm_client, risk_scoring

MITRE = {
    "failed_logins": ("T1110", "Brute Force"),
    "firewall": ("T1562.001", "Disable or Modify Tools"),
    "password_policy": ("T1110", "Brute Force"),
    "inactive_users": ("T1078", "Valid Accounts"),
    "unusual_hours": ("T1078", "Valid Accounts"),
    "outdated": ("T1190", "Exploit Public-Facing Application"),
    "privileges": ("T1098", "Account Manipulation"),
    "missing_updates": ("T1190", "Exploit Public-Facing Application"),
}

CORRELATION_RULES = [
    ({"failed_logins", "password_policy"},
     "Active password guessing + no/weak lockout = high chance an attacker succeeds. Enable lockout now."),
    ({"failed_logins", "inactive_users"},
     "Failed logons touched accounts that also look stale — treat targeted accounts as possibly compromised."),
    ({"firewall", "privileges"},
     "Firewall off + extra admins = one foothold becomes domain-wide lateral movement."),
    ({"unusual_hours", "privileges"},
     "Off-hours activity involving privileged accounts — verify with change records before dismissing."),
    ({"outdated", "missing_updates"},
     "Known patches are missing; exploit code for unpatched Windows bugs ships within weeks of disclosure."),
    ({"failed_logins", "firewall"},
     "Internet-facing guessing with no firewall = credential-stuffing bots can reach the host directly."),
    ({"inactive_users", "privileges"},
     "Stale accounts holding admin rights are a favorite persistence path for attackers."),
    ({"password_policy", "inactive_users"},
     "Weak credentials plus dormant accounts widen the guessing window — harden the policy and "
     "retire stale accounts together."),
    ({"failed_logins", "privileges"},
     "Password attacks reaching privileged accounts: reset those credentials and review admin "
     "membership immediately."),
    ({"firewall", "outdated"},
     "Unpatched host with firewall gaps is directly exposed to internet scanning and exploitation."),
]


def correlations(findings):
    ids = {f.get("check_id") for f in findings}
    hits = []
    for need, text in CORRELATION_RULES:
        if need <= ids:
            hits.append(text)
    return hits


def _top_detail(findings, check_id):
    for f in findings:
        if f.get("check_id") == check_id:
            return f.get("details", "")
    return ""


def narrative(findings, host=None, prev_score=None):
    """Dynamic 3-5 sentence brief built from real data."""
    if not findings:
        return ("No security issues were detected by the eight checks. Continue periodic "
                "audits after any configuration change.")
    score, level = risk_scoring.overall_score(findings)
    counts = risk_scoring.categorize(findings)
    hi = counts["Critical"] + counts["High"]
    host = host or "the host"
    parts = [f"Audit of {host} scored {score}/100 ({level}) with {len(findings)} finding(s) "
             f"({hi} critical/high)."]
    # anchor on the worst finding, using its real numbers
    worst = max(findings, key=lambda f: f.get("score", 0))
    tid, tname = MITRE.get(worst.get("check_id"), ("—", "General"))
    parts.append(f"Top risk is '{worst.get('title')}' (MITRE {tid} {tname}): {worst.get('details', '')}")
    # quote live credential-attack evidence straight from the log analysis
    brute = next((f for f in findings if f.get("check_id") == "failed_logins"), None)
    if brute:
        bt, bn = MITRE["failed_logins"]
        parts.append(f"Credential attack evidence (MITRE {bt} {bn}): {brute.get('details', '')}")
    if counts["Critical"] or counts["High"]:
        parts.append(f"Act on the {hi} critical/high item(s) first — they combine into a viable "
                     f"attack path rather than isolated weaknesses.")
    else:
        parts.append("No critical/high items; remaining findings are hygiene-level hardening.")
    if prev_score is not None:
        delta = score - prev_score
        if delta > 0:
            parts.append(f"Risk rose {delta} points vs the previous audit.")
        elif delta < 0:
            parts.append(f"Risk improved {abs(delta)} points vs the previous audit.")
        else:
            parts.append("Risk is unchanged vs the previous audit.")
    corr = correlations(findings)
    if corr:
        parts.append("Cross-check insight: " + corr[0])
    return " ".join(parts)


def priorities(findings):
    """Top 3 remediation actions ordered by score (for the dashboard)."""
    ranked = sorted(findings, key=lambda f: f.get("score", 0), reverse=True)[:3]
    return [{"title": f.get("title"), "score": f.get("score", 0),
             "severity": f.get("severity"), "remediation": f.get("remediation", "")}
            for f in ranked]


# --- kill-chain / attack-path analysis (offline, evidence-driven) ------------
# Simplified MITRE kill chain: which audit stages each detection maps onto.
KILL_CHAIN = [
    ("Initial access", "TA0001", {"outdated", "missing_updates"}),
    ("Defense evasion", "TA0005", {"firewall"}),
    ("Credential access", "TA0006", {"failed_logins", "password_policy"}),
    ("Persistence", "TA0003", {"inactive_users", "unusual_hours"}),
    ("Privilege escalation", "TA0004", {"privileges"}),
]


def attack_path(findings):
    """Ordered kill-chain steps built from the ACTUAL findings.

    Steps are ordered the way an attacker would chain them, each quoting the
    evidence from the detection that fills that stage. ``viable`` is True when
    at least 3 stages line up including credential access — i.e. the findings
    combine into a plausible attack path rather than isolated weaknesses.
    """
    steps = []
    for stage, tactic, ids in KILL_CHAIN:
        for f in findings:
            if f.get("check_id") in ids:
                tid, tname = MITRE.get(f.get("check_id"), ("—", "General"))
                steps.append({
                    "order": len(steps) + 1,
                    "stage": stage,
                    "tactic": tactic,
                    "technique": f"{tid} {tname}",
                    "check_id": f.get("check_id"),
                    "title": f.get("title", ""),
                    "severity": f.get("severity", ""),
                    "score": f.get("score", 0),
                    "evidence": f.get("details", ""),
                })
    if not steps:
        return {"steps": [], "stages": [], "viable": False,
                "narrative": ("No attack path detected — this audit raised no "
                              "findings that chain together.")}
    stages = []
    for s in steps:
        if s["stage"] not in stages:
            stages.append(s["stage"])
    viable = len(stages) >= 3 and "Credential access" in stages
    chain = " → ".join(stages)
    worst = max(steps, key=lambda s: s.get("score", 0))
    if viable:
        narrative = (f"Viable attack path across {len(stages)} kill-chain stages: "
                     f"{chain}. Weakest link: '{worst['title']}' "
                     f"({worst['technique']}) — {worst['evidence']} "
                     f"Break the chain at the credential-access stage first.")
    else:
        narrative = (f"Partial chain only ({chain}) — the findings do not yet "
                     f"combine into a full attack path. Highest-impact step: "
                     f"'{worst['title']}' ({worst['technique']}).")
    return {"steps": steps, "stages": stages, "viable": viable,
            "narrative": narrative}


def exec_summary(findings, host=None, prev_score=None):
    """2-3 sentence board-level summary — always offline-computable.

    Written for management: risk rating, primary concern, trend, and the
    approval-required action. No jargon dumps, no automated-action advice.
    """
    host = host or "the host"
    if not findings:
        return (f"{host} passed all eight checks with a risk score of 0/100 — "
                f"no security issues require management attention at this time.")
    score, level = risk_scoring.overall_score(findings)
    counts = risk_scoring.categorize(findings)
    hi = counts["Critical"] + counts["High"]
    worst = max(findings, key=lambda f: f.get("score", 0))
    tid, tname = MITRE.get(worst.get("check_id"), ("—", "General"))
    parts = [
        f"{host} is rated {level} risk at {score}/100 with {len(findings)} "
        f"finding(s) ({counts['Critical']} critical, {counts['High']} high).",
        f"Primary concern: '{worst.get('title')}' ({tid} {tname}).",
    ]
    if prev_score is not None:
        delta = score - prev_score
        if delta > 0:
            parts.append(f"Risk rose {delta} points since the previous audit.")
        elif delta < 0:
            parts.append(f"Risk fell {abs(delta)} points since the previous audit.")
    if hi:
        parts.append(f"Management action: approve remediation of the {hi} "
                     f"critical/high item(s) — the audit is read-only and "
                     f"nothing was changed automatically.")
    else:
        parts.append("Management action: review the hygiene-level items at the "
                     "next maintenance window; no critical/high exposure.")
    return " ".join(parts)


def brief(findings, host=None, prev_score=None):
    """Everything the dashboard needs for the AI panel.

    Works offline (deterministic) and online (LLM-polished narrative),
    switching dynamically via ``llm_client``. Falls back instantly.
    """
    narrative_text = narrative(findings, host, prev_score)
    source = "offline"
    if findings and llm_client.available():
        polished = llm_client.chat([
            {"role": "system",
             "content": "You are a SOC lead writing a 3-4 sentence briefing for a "
                        "Windows server audit. Keep every fact and number from the "
                        "input, write for a busy administrator, mention no automated "
                        "action (admin approval required)."},
            {"role": "user", "content": narrative_text},
        ], max_tokens=260)
        if polished:
            narrative_text, source = polished, "llm"
    return {
        "narrative": narrative_text,
        "source": source,
        "correlations": correlations(findings),
        "priorities": priorities(findings),
        "attack_path": attack_path(findings),
        "exec": exec_summary(findings, host, prev_score),
        "techniques": sorted({f"{MITRE[c][0]} {MITRE[c][1]}" for c in
                             (f.get("check_id") for f in findings) if c in MITRE}),
    }
