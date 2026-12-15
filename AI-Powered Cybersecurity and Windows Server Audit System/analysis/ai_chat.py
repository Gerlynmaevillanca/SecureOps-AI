"""AI chat assistant — natural-language questions about the CURRENT audit.

Two layers, switching dynamically through ``analysis/llm_client``:

**Offline (always available):** an intent + evidence engine. Every answer is
composed from the real audit data — scores, counts, accounts, IPs, policy
values, remediation text — so replies are grounded, never hallucinated.

**Online (optional):** when an LLM endpoint is configured, the question is
answered with the full audit context embedded in the prompt (analyst persona,
read-only constraints). On ANY failure the offline answer is returned
instantly — the chat never hangs and never depends on the network.

Lab-safe: no passwords in prompts or logs, no automated-action advice,
admin approval required for all remediation (read-only audit).
"""
import re

from analysis import llm_client, local_ai, risk_scoring

SUGGESTIONS = [
    "What should I fix first?",
    "Explain the risk score",
    "Show the attack path",
    "Any brute-force attempts?",
    "Is the firewall disabled?",
    "Which accounts are risky?",
]

_SYSTEM = (
    "You are SecureOps AI, a SOC analyst assistant answering questions about a "
    "Windows Server security audit. Rules: answer ONLY from the audit context "
    "provided — quote real evidence (accounts, IPs, counts, policy values); "
    "2-5 sentences, plain English for a busy administrator; this is a read-only "
    "audit, so never suggest or perform automated action — every remediation "
    "requires administrator approval; if the context does not contain the "
    "answer, say so and suggest what to check next in Event Viewer."
)

_STOP = {
    "what", "which", "where", "when", "there", "this", "that", "these", "those",
    "about", "from", "with", "have", "your", "please", "server", "audit",
    "finding", "findings", "issue", "issues", "security", "system", "windows",
    "does", "give", "tell", "show", "much", "many", "been", "into", "over",
    "some", "any", "all", "the", "and", "for", "are", "was", "were", "you",
    "help", "would", "could", "should", "check", "checks", "host", "help",
}


def _f(ctx, cid):
    for f in ctx.get("findings") or []:
        if f.get("check_id") == cid:
            return f
    return None


def _score_line(ctx):
    c = ctx.get("counts") or {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    return (f"Overall risk {ctx.get('score', '?')}/100 "
            f"({ctx.get('level', '?')}) — {c['Critical']} critical, "
            f"{c['High']} high, {c['Medium']} medium, {c['Low']} low "
            f"across {len(ctx.get('findings') or [])} finding(s).")


def _trend_line(ctx):
    prev = ctx.get("prev_score")
    if prev is None:
        return ""
    score = ctx.get("score", 0)
    delta = score - prev
    if delta > 0:
        return f" Risk rose {delta} points vs the previous audit ({prev}/100)."
    if delta < 0:
        return f" Risk fell {abs(delta)} points vs the previous audit ({prev}/100)."
    return " Risk is unchanged vs the previous audit."


# --- offline intents (each quotes real evidence) -----------------------------

def _intent_help(ctx):
    return ("I answer questions about THIS audit using its real evidence — "
            "offline by default, LLM-powered when configured. Try: "
            + "; ".join(SUGGESTIONS[:4]) + ".")


def _intent_fix_first(ctx):
    pr = local_ai.priorities(ctx.get("findings") or [])
    if not pr:
        return ("No findings — nothing needs fixing. This host passed all "
                "eight checks; re-run an audit after any configuration change.")
    lines = ["Fix these first (administrator approval required):"]
    for i, p in enumerate(pr, 1):
        rem = (p.get("remediation") or "").strip()
        if len(rem) > 200:
            rem = rem[:200].rsplit(" ", 1)[0] + "…"
        lines.append(f"{i}. [{p['severity']} · score {p['score']}] "
                     f"{p['title']} — {rem}")
    return "\n".join(lines)


def _intent_attack_path(ctx):
    ap = local_ai.attack_path(ctx.get("findings") or [])
    if not ap["steps"]:
        return ap["narrative"]
    stages = ", ".join(ap["stages"])
    return (f"{ap['narrative']}\nStages in order: {stages}. "
            f"Each step above quotes the evidence from the detection that "
            f"fills it.")


def _intent_score(ctx):
    worst = max(ctx.get("findings") or [], key=lambda f: f.get("score", 0),
                default=None)
    line = _score_line(ctx) + _trend_line(ctx)
    if worst:
        tid, tname = local_ai.MITRE.get(worst.get("check_id"), ("—", "General"))
        line += (f" Biggest contributor: '{worst.get('title')}' "
                 f"(score {worst.get('score')}, MITRE {tid} {tname}).")
    return line


def _intent_brute(ctx):
    f = _f(ctx, "failed_logins")
    if not f:
        return ("No brute-force evidence in this audit — the failed-logon check "
                "(Event 4625) found no repeated guessing. Keep monitoring.")
    out = f"Credential-guessing evidence: {f['details']}"
    pol = _f(ctx, "password_policy")
    if pol:
        out += (f" Combined with the password policy finding ({pol['details']}) "
                f"an attacker is unlikely to be locked out. Enable lockout "
                f"after administrator review.")
    return out


def _intent_firewall(ctx):
    f = _f(ctx, "firewall")
    if not f:
        return ("The firewall check passed — no disabled Defender Firewall "
                "profiles were reported in this audit.")
    if "unknown" in (f.get("title") or "").lower():
        return f"{f['title']}: {f['details']} Run the collector as Administrator for a full reading."
    return (f"Firewall finding: {f['details']} This is MITRE T1562.001 "
            f"(Disable or Modify Tools) — restore the profile(s) with "
            f"administrator approval.")


def _intent_password(ctx):
    f = _f(ctx, "password_policy")
    if not f:
        return ("The password/lockout policy check passed — minimum length, "
                "maximum age and lockout threshold were all within policy.")
    return (f"Password policy finding: {f['details']} Hardening this "
            f"(MITRE T1110 context) needs administrator approval — no policy "
            f"is changed by this audit.")


def _intent_accounts(ctx):
    bits = []
    for cid, label in (("inactive_users", "Stale/enabled accounts"),
                       ("unusual_hours", "Off-hours logons"),
                       ("privileges", "Privileged groups")):
        f = _f(ctx, cid)
        if f:
            bits.append(f"{label}: {f['details']}")
    if not bits:
        return ("No risky-account findings in this audit — no stale enabled "
                "accounts, no off-hours logons and no oversized admin groups "
                "were detected.")
    return " ".join(bits) + " Verify these accounts before any change — admin approval required."


def _intent_ip(ctx):
    found = []
    for f in ctx.get("findings") or []:
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                             f.get("details", "") or ""):
            if ip not in ("0.0.0.0", "255.255.255.255"):
                found.append((ip, f.get("title", "")))
    if not found:
        return ("No remote source IPs were recorded in this audit's findings — "
                "either activity was local or the collector needs to run as "
                "Administrator to capture network logon details.")
    seen, lines = set(), []
    for ip, title in found:
        if ip in seen:
            continue
        seen.add(ip)
        lines.append(f"{ip} — seen in: {title}")
    return "Source IPs in this audit:\n" + "\n".join(lines)


def _intent_patch(ctx):
    bits = []
    for cid in ("outdated", "missing_updates"):
        f = _f(ctx, cid)
        if f:
            bits.append(f"{f['title']}: {f['details']}")
    if not bits:
        return ("No patch findings — the system build and hotfix list were "
                "within expectations for this audit.")
    return (" ".join(bits) + " Unpatched exposure maps to MITRE T1190 — "
            "schedule patching under administrator approval.")


def _intent_mitre(ctx):
    techs = sorted({f"{local_ai.MITRE[c][0]} {local_ai.MITRE[c][1]}" for c in
                    (f.get("check_id") for f in (ctx.get("findings") or []))
                    if c in local_ai.MITRE})
    if not techs:
        return "No MITRE ATT&CK techniques apply — this audit raised no findings."
    return "ATT&CK techniques evidenced in this audit: " + ", ".join(techs) + "."


def _intent_trend(ctx):
    prev = ctx.get("prev_score")
    if prev is None:
        return (_score_line(ctx) +
                " No previous audit is stored yet, so there is no trend to "
                "compare against — run a second audit to see the delta.")
    return _score_line(ctx) + _trend_line(ctx)


def _intent_remediate(ctx):
    return _intent_fix_first(ctx)


def _intent_why(ctx):
    corr = local_ai.correlations(ctx.get("findings") or [])
    if not corr:
        return ("No cross-check correlations fired — the findings in this "
                "audit do not reinforce each other.")
    return ("Why they matter together:\n" +
            "\n".join(f"• {c}" for c in corr))


def _intent_findings(ctx):
    fs = ctx.get("findings") or []
    if not fs:
        return "No findings — all eight checks passed on this host."
    lines = [_score_line(ctx)]
    for f in sorted(fs, key=lambda x: x.get("score", 0), reverse=True):
        lines.append(f"• [{f.get('severity')} · {f.get('score')}] "
                     f"{f.get('title')} ({f.get('check_id')})")
    return "\n".join(lines)


def _intent_keyword(q, ctx):
    words = [w for w in re.findall(r"[a-z0-9]{4,}", q.lower())
             if w not in _STOP]
    hits = []
    for f in ctx.get("findings") or []:
        blob = (f.get("title", "") + " " + f.get("details", "")).lower()
        if any(w in blob for w in words):
            hits.append(f)
    if not hits:
        return None
    lines = [f"Matched {len(hits)} finding(s) against your words:"]
    for f in hits[:3]:
        lines.append(f"• {f.get('title')}: {f.get('details')}")
    if len(hits) > 3:
        lines.append(f"(+{len(hits) - 3} more — refine your question)")
    return "\n".join(lines)


def _offline_answer(q, ctx):
    """Grounded answer from audit data. Returns (text, intent)."""
    ql = q.lower()
    rules = [
        ("help", r"\b(help|what can you do|capabilit|how do you work|who are you)\b", lambda c: _intent_help(c)),
        ("attack_path", r"(attack path|kill chain|how (could|would) .*attack|chain of|stage[s]? of)", lambda c: _intent_attack_path(c)),
        ("fix_first", r"(fix first|what should i|priorit|top ?[0-3]\b|start with|remediate first|do first)", lambda c: _intent_fix_first(c)),
        ("brute", r"(brute|failed login|failed logon|4625|password guess|guessing|credential stuff)", lambda c: _intent_brute(c)),
        ("firewall", r"firewall", lambda c: _intent_firewall(c)),
        ("password", r"(password|lockout|complexity|policy)", lambda c: _intent_password(c)),
        ("accounts", r"(account|user|stale|inactive|dormant|who |admin group|privileg)", lambda c: _intent_accounts(c)),
        ("ip", r"(ip|source|where .*from|address|remote|origin)", lambda c: _intent_ip(c)),
        ("patch", r"(patch|update|outdated|vuln|cve|missing kb|hotfix)", lambda c: _intent_patch(c)),
        ("mitre", r"(mitre|technique|ttp|att&ck|attack framework)", lambda c: _intent_mitre(c)),
        ("trend", r"(trend|worse|improve|previous audit|compar|delta|chang|last time)", lambda c: _intent_trend(c)),
        ("remediation", r"(how do i fix|how to fix|remediation|solution|mitigation)", lambda c: _intent_remediate(c)),
        ("score", r"(risk score|score|how bad|overall|status|summary|overview|health|severity)", lambda c: _intent_score(c)),
        ("explain", r"(why|explain|correlat|combine|together)", lambda c: _intent_why(c)),
        ("findings", r"(finding|what did you find|issue|problem|detect|show.*all)", lambda c: _intent_findings(c)),
    ]
    for intent, pattern, fn in rules:
        if re.search(pattern, ql):
            return fn(ctx), intent
    kw = _intent_keyword(q, ctx)
    if kw:
        return kw, "keyword"
    return _intent_help(ctx), "default"


# --- online path (LLM with full audit context) -------------------------------

def _context_block(ctx):
    counts = ctx.get("counts") or {}
    lines = [
        f"Host: {ctx.get('host', 'unknown')}",
        f"Risk: {ctx.get('score', '?')}/100 ({ctx.get('level', '?')}) — "
        f"C{counts.get('Critical', 0)} H{counts.get('High', 0)} "
        f"M{counts.get('Medium', 0)} L{counts.get('Low', 0)}",
    ]
    for f in ctx.get("findings") or []:
        rem = (f.get("remediation") or "")[:160]
        lines.append(f"- [{f.get('severity')} {f.get('score')}] "
                     f"{f.get('title')}: {f.get('details')} | Fix: {rem}")
    ap = local_ai.attack_path(ctx.get("findings") or [])
    if ap["steps"]:
        lines.append("Attack path: " + ap["narrative"])
    corr = local_ai.correlations(ctx.get("findings") or [])
    if corr:
        lines.append("Correlations: " + " | ".join(corr))
    prev = ctx.get("prev_score")
    if prev is not None:
        lines.append(f"Previous audit score: {prev}/100")
    return "\n".join(lines)


def answer(question, ctx):
    """Answer a question about the audit. Returns a JSON-safe dict:
    ``answer``, ``source`` (offline|llm), ``intent``, ``suggestions``."""
    q = (question or "").strip()
    offline_text, intent = _offline_answer(q or "", ctx)
    result = None
    if q and llm_client.available():
        result = llm_client.chat([
            {"role": "system", "content": _SYSTEM},
            {"role": "user",
             "content": _context_block(ctx) + "\n\nQuestion: " + q},
        ], max_tokens=320)
    return {
        "answer": result or offline_text,
        "source": "llm" if result else "offline",
        "intent": intent,
        "suggestions": SUGGESTIONS,
    }
