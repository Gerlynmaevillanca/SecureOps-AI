# SecureOps AI — AI-Powered Cybersecurity and Windows Server Audit System

Proposed project name from spec: **SecureOps AI**

Business problem: Many small organizations lack dedicated cybersecurity personnel.
Administrators need help identifying suspicious activity, weak configurations, and security risks.

What the system does: analyzes Windows Server audit information and produces a
security assessment report. Flow:

```
Event Logs → Python Collector → AI Analysis → Suspicious Pattern → Security Alert → Administrator Investigation
```

## What it detects (per spec)

- Repeated failed logins
- Disabled firewall
- Weak password policies
- Inactive user accounts
- Unusual login times
- Outdated systems
- Excessive user privileges
- Missing security updates (when data is available)

## Features (per spec table)

| Feature | Implementation |
|---|---|
| Log Collection | `collectors/Collect-SecureOpsAudit.ps1` + `collectors/collector.py` |
| AI Log Analysis | `analysis/ai_summarizer.py` (evidence-driven summaries + optional OpenAI API) |
| Security Audit | `analysis/rules.py` — 8 checks |
| Risk Scoring | `analysis/risk_scoring.py` — Critical/High/Medium/Low + 0-100 score |
| Alert Dashboard | Flask `templates/dashboard.html` at `/` |
| Report Generator | HTML report at `/report` + JSON export at `/api/report` |
| Remediation Guide | `analysis/remediation.py` — corrective actions, admin approval required |

## Technologies (per spec)

Windows Server 2019 Standard, Windows Event Viewer, PowerShell, Python, Flask,
SQLite (PostgreSQL-ready via `DATABASE_URL`), Windows Defender Firewall, AI API or local model.

Five-year potential: High — WEF 2026 cybersecurity outlook highlights growing
complexity of cyber risks and need for adapted security capabilities. AI-assisted
security operations is a major growth area.

## Quick start (lab only)

> Safety (per spec): Use only authorized lab systems/VMs. Analyze logs from your
> own VMs. Do not collect real employee passwords. Do not deploy malware or exploit
> public systems. Do not automatically disable accounts based only on AI suspicion.
> Require administrator approval for remediation. This tool is read-only audit —
> it never disables accounts or changes firewall.

1. On Windows Server 2019 (or any Windows lab VM), run PowerShell as Admin:

```powershell
powershell -ExecutionPolicy Bypass -File collectors\Collect-SecureOpsAudit.ps1 -OutFile audit.json
```

2. On analyst machine:

```powershell
pip install -r requirements.txt
python sample_data\generate_sample.py
python app.py
# open http://127.0.0.1:5000
# Upload audit.json via dashboard, or place in data\inbox\
```

3. AI runs **both offline and online, switching dynamically** (`AI_MODE`):

   | `AI_MODE` | Behaviour |
   |---|---|
   | `auto` (default) | Use the LLM when configured; on ANY failure (no internet, bad key, timeout) fall back to the built-in engine instantly — the UI never hangs |
   | `offline` | Never call out — pure local engine (air-gapped VM demo) |
   | `online` | Prefer the LLM; still falls back safely if it fails |

   Configure with `OPENAI_API_KEY` (hosted OpenAI) or `OPENAI_BASE_URL` (any
   OpenAI-compatible server: Ollama, LM Studio, vLLM — a local model counts as
   "online" without leaving the lab), plus optional `OPENAI_MODEL` and
   `LLM_TIMEOUT` (default 8 s fail-fast). Without any configuration the
   built-in evidence-driven engine is used and no data leaves the host.
   The dashboard AI panel shows the live mode chip (`GET /api/ai-status`).

4. Optional PostgreSQL (default is SQLite, per spec either is fine):

```powershell
# pip install already includes psycopg[binary]
$env:DATABASE_URL = "postgresql://user:pass@localhost:5432/secureops"
python app.py
```

## Project layout

```
app.py                      Flask dashboard + API + report generator
database.py                 SQLite/PostgreSQL store (audits, findings) via DATABASE_URL
config.py                   thresholds / scoring weights
collectors/
  Collect-SecureOpsAudit.ps1  Windows Event Log + config collector
  collector.py                normalizer: collector JSON -> events[]
analysis/
  rules.py                  8 detection rules
  risk_scoring.py           severity mapping + 0-100 score
  ai_summarizer.py          evidence-driven per-finding summaries + optional LLM hook
  remediation.py            fix guidance (approval-gated)
sample_data/
  generate_sample.py        creates demo audit.json with all 8 issues
  audit_sample.json         (generated) demo input
templates/
  dashboard.html            Alert dashboard
  report.html               Printable audit report
static/
  style.css
data/inbox/                 drop collector JSON here (auto-ingested on startup)
reports/                    generated HTML reports
```

## Dynamic demo (virtual machine / classroom)

The dashboard is fully dynamic — nothing is hardcoded for the demo:

1. **⚡ Run live collection** (toolbar button, or `POST /api/collect`) runs
   `Collect-SecureOpsAudit.ps1` on the machine hosting the app and ingests the
   result — one click audits the live host inside your VM.
2. **🤖 AI analysis panel** works **offline and online, switching dynamically**:
   the offline engine (`analysis/local_ai.py`) needs **no API key / no internet**
   (important in a lab VM) and builds a dynamic narrative from the real finding
   data, MITRE ATT&CK technique tags, cross-check correlation insights, top-3
   priorities, a **simulated attack path** (kill-chain steps ordered the way an
   attacker would chain them, each quoting the detection evidence), and a
   **board-level executive summary** (also printed at the top of `/report`).
   When an LLM is configured (`OPENAI_API_KEY` or `OPENAI_BASE_URL`, e.g.
   Ollama), the same panel is rewritten by the LLM via `analysis/llm_client.py`
   — and falls back to the local engine instantly on any failure. The chip in
   the panel header shows which mode is live.
2b. **💬 AI chat** — ask questions about the current audit ("What should I fix
   first?", "Is the firewall disabled?", "Which source IPs are in the log?").
   `analysis/ai_chat.py` answers from the audit's own evidence offline; with an
   LLM configured the question is answered with the full audit context embedded
   in the prompt. Same instant fallback, same mode chip.
3. **Upload / inbox / demo** still work for producing contrast audits, and
   **⇄ Compare** shows what changed between any two audits.

Typical demo script: open dashboard → ⚡ Run live collection (real host) →
↻ Load attack demo (WIN-SRV2019-LAB, 8 findings, Critical 92) → Compare the two
→ show AI panel + print report.

## API

- `GET /` — dashboard (`?audit_id=N` to view a specific audit)
- `GET /report` — printable report
- `GET /compare?a=5&b=7` — side-by-side audit comparison
- `GET /api/findings`, `/api/summary`, `/api/report`, `/api/history`, `/api/host`, `/api/events`
- `GET /api/ai-brief` — offline AI narrative + MITRE tags + correlations + priorities + attack path + exec summary
- `GET /api/ai-status` — live AI mode (online LLM vs offline engine, model, endpoint, last error)
- `POST /api/ai-chat` `{"question": "...", "audit_id": 1}` — ask the AI anything about an audit: offline intent engine by default, LLM with full audit context when configured, instant fallback
- `POST /api/collect` — run the PowerShell collector on this host and ingest (Windows)
- `POST /api/ack/<id> {"status":"acked"|"open"}` — persisted admin acknowledgement (safety: ack ≠ auto-fix)
- `POST /api/ingest` — upload collector JSON `{"audit": {...}}` or raw events
- `POST /upload` — browser file upload form on dashboard
- `POST /api/analyze-sample` — re-run analysis on bundled sample
- `GET /export.csv` — spreadsheet export

## Tests

Stdlib only, no new deps:

```powershell
python -m unittest discover -s tests -v
```

## Why this fits Windows Server / networking / security / ethical hacking coursework

Read-only audit of real artifacts students already study: Event IDs 4624/4625/4634/4720/4732,
`Get-NetFirewallProfile`, `net accounts`, local users/groups, `Get-HotFix`/`Win32_OperatingSystem`.
No exploitation, no password collection.
