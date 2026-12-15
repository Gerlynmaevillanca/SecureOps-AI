"""SecureOps AI — Flask alert dashboard + report generator."""
import csv
import io
import json
import os
import subprocess
from pathlib import Path
from flask import Flask, jsonify, redirect, render_template, request, Response

from collectors.collector import normalize
from analysis import rules, risk_scoring, ai_summarizer, remediation, local_ai, llm_client, ai_chat
import database

BASE = Path(__file__).parent
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # collector JSON is KBs; refuse huge uploads
database.init_db()


def _with_ai(findings):
    """Recompute AI summaries + remediation at read time.

    Findings are stored in SQLite, but the explanation text must never go
    stale/canned: every render derives it from the finding's own evidence.
    """
    for f in findings:
        try:
            f["ai_summary"] = ai_summarizer.summarize(f)
        except Exception:
            f["ai_summary"] = f.get("details", "")
        if not f.get("remediation"):
            f["remediation"] = remediation.for_finding(f)
    return findings


def analyze_and_store(raw):
    audit = normalize(raw)
    findings = rules.run_all(audit)
    for f in findings:
        f["ai_summary"] = ai_summarizer.summarize(f)
        f["remediation"] = remediation.for_finding(f)
    score, level = risk_scoring.overall_score(findings)
    counts = risk_scoring.categorize(findings)
    audit_id = database.save_audit(audit.get("hostname", "unknown"), raw)
    database.save_findings(audit_id, findings)
    return {"audit_id": audit_id, "hostname": audit.get("hostname"),
            "score": score, "level": level, "counts": counts,
            "findings": findings, "audit": audit}


def load_sample():
    p = BASE / "sample_data" / "audit_sample.json"
    if not p.exists():
        import importlib.util
        spec = importlib.util.spec_from_file_location("gen", BASE / "sample_data" / "generate_sample.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.main()
    return json.loads(p.read_text(encoding="utf-8-sig"))


def _selected_audit_id():
    try:
        aid = int(request.args.get("audit_id", "0"))
        return aid or None
    except (TypeError, ValueError):
        return None


def _dashboard_context(audit_id=None):
    audit = database.get_audit(audit_id) if audit_id else database.latest_audit()
    if audit is None and audit_id:
        audit = database.latest_audit()  # stale link -> latest, never auto-ingest
    if audit is None:
        data = analyze_and_store(load_sample())  # first boot, empty DB only
        return data["audit_id"], data["audit"], data["findings"], data["score"], data["level"], data["counts"]
    findings = _with_ai(database.findings_for_audit(audit["id"]))
    try:
        raw = json.loads(audit["raw_json"]) if audit.get("raw_json") else {}
    except (json.JSONDecodeError, TypeError):
        raw = {}  # corrupt row must not 500 the dashboard
    norm = normalize(raw)
    score, level = risk_scoring.overall_score(findings)
    counts = risk_scoring.categorize(findings)
    return audit["id"], norm, findings, score, level, counts


def _prev_score(audit_id):
    """Score of the audit before this one (for trend delta)."""
    row = database.prev_audit(audit_id)
    if not row:
        return None
    findings = database.findings_for_audit(row["id"])
    return risk_scoring.overall_score(findings)[0] if findings else 0


def _host_info(norm):
    fw = norm.get("firewall") or []
    disabled = [str(p.get("Name", "?")) for p in fw
                if str(p.get("Enabled", "")).lower() in ("false", "0", "no")]
    return {
        "hostname": norm.get("hostname", "?"),
        "os": (norm.get("os") or {}).get("Caption", (norm.get("os") or {}).get("caption", "?")),
        "build": (norm.get("os") or {}).get("BuildNumber", (norm.get("os") or {}).get("build", "?")),
        "collected": norm.get("collected_at", ""),
        "users": len(norm.get("users") or []),
        "groups": len(norm.get("groups") or []),
        "events": len(norm.get("events") or []),
        "hotfixes": len(norm.get("hotfixes") or []),
        "fw_total": len(fw),
        "fw_disabled": disabled,
    }


# ingest bundled sample on first boot so dashboard is never empty
if database.latest_audit() is None:
    try:
        analyze_and_store(load_sample())
    except Exception as exc:
        print("sample ingest failed:", exc)

# auto-ingest data/inbox/*.json (collector drops)
inbox = BASE / "data" / "inbox"
inbox.mkdir(parents=True, exist_ok=True)
for f in sorted(inbox.glob("*.json")):
    try:
        analyze_and_store(json.loads(f.read_text(encoding="utf-8-sig")))
    except Exception as exc:
        print(f"inbox {f.name} failed:", exc)


@app.get("/")
def dashboard():
    aid, norm, findings, score, level, counts = _dashboard_context(_selected_audit_id())
    ai = local_ai.brief(findings, norm.get("hostname", "host"), _prev_score(aid))
    return render_template("dashboard.html", findings=findings, score=score,
                           level=level, counts=counts, host=_host_info(norm),
                           audit_id=aid, audits=database.list_audits(),
                           events=norm.get("events", [])[-60:], ai=ai,
                           ai_status=llm_client.status(),
                           suggestions=ai_chat.SUGGESTIONS)


@app.get("/report")
def report():
    aid, norm, findings, score, level, counts = _dashboard_context(_selected_audit_id())
    return render_template("report.html", findings=findings, score=score,
                           level=level, counts=counts, host=_host_info(norm),
                           audit_id=aid,
                           exec_summary=local_ai.exec_summary(
                               findings, norm.get("hostname", "host"),
                               _prev_score(aid)))


@app.get("/api/findings")
def api_findings():
    aid = _selected_audit_id()
    if aid and database.get_audit(aid) is None:
        aid = None  # stale id -> latest, consistent with pages
    rows = database.findings_for_audit(aid) if aid else database.latest_findings()
    return jsonify(_with_ai(rows))


@app.get("/api/summary")
def api_summary():
    _, _, findings, score, level, counts = _dashboard_context(_selected_audit_id())
    return jsonify({"score": score, "level": level, "counts": counts, "total": len(findings)})


@app.get("/api/report")
def api_report():
    _, _, findings, score, level, _ = _dashboard_context(_selected_audit_id())
    return jsonify({"score": score, "level": level, "findings": findings})


@app.get("/api/history")
def api_history():
    return jsonify(database.list_audits())


@app.get("/api/host")
def api_host():
    _, norm, _, _, _, _ = _dashboard_context(_selected_audit_id())
    return jsonify(_host_info(norm))


@app.get("/api/events")
def api_events():
    _, norm, _, _, _, _ = _dashboard_context(_selected_audit_id())
    return jsonify(norm.get("events", [])[-200:])


@app.get("/export.csv")
def export_csv():
    _, _, findings, _, _, _ = _dashboard_context(_selected_audit_id())
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "score", "status", "check_id", "title", "details", "ai_summary", "remediation"])
    for f in findings:
        w.writerow([f.get("severity"), f.get("score"), f.get("status", "open"), f.get("check_id"),
                    f.get("title"), f.get("details"), f.get("ai_summary"), f.get("remediation")])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=secureops-report.csv"})


@app.get("/compare")
def compare():
    try:
        a = int(request.args.get("a", "0"))
        b = int(request.args.get("b", "0"))
    except (TypeError, ValueError):
        a, b = 0, 0
    audits = database.list_audits()
    ids = [x["id"] for x in audits]
    if not a or a not in ids:
        a = ids[-1] if ids else 0
    if not b or b not in ids:
        b = ids[0] if ids else 0
    fa = {f["check_id"]: f for f in database.findings_for_audit(a)} if a else {}
    fb = {f["check_id"]: f for f in database.findings_for_audit(b)} if b else {}
    rows = []
    for cid in sorted(set(fa) | set(fb)):
        ra, rb = fa.get(cid), fb.get(cid)
        rows.append({"check_id": cid, "a": ra, "b": rb,
                     "changed": (ra or {}).get("severity") != (rb or {}).get("severity")
                     or (ra or {}).get("title") != (rb or {}).get("title")})
    return render_template("compare.html", audits=audits, a=a, b=b, rows=rows)


@app.post("/api/ack/<int:finding_id>")
def api_ack(finding_id):
    data = request.get_json(force=True, silent=True) or {}
    status = data.get("status", "acked")
    try:
        changed = database.set_status(finding_id, status)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    if not changed:
        return jsonify({"ok": False, "error": "finding not found"}), 404
    return jsonify({"ok": True, "changed": changed, "status": status})


@app.post("/api/collect")
def api_collect():
    """Run the PowerShell collector on THIS machine and ingest results.
    Makes the demo dynamic: in a Windows VM, one click audits the live host."""
    if os.name != "nt":
        return jsonify({"ok": False,
                        "error": "Live collection needs Windows. Use Upload instead."}), 501
    script = BASE / "collectors" / "Collect-SecureOpsAudit.ps1"
    out = BASE / "data" / "live_audit.json"
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", str(script), "-OutFile", str(out), "-EventDays", "7"],
            capture_output=True, text=True, timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if not out.exists():
            return jsonify({"ok": False, "error": (proc.stderr or proc.stdout or "collector failed").strip()[:500]}), 500
        raw = json.loads(out.read_text(encoding="utf-8-sig"))
    except subprocess.TimeoutExpired:
        return jsonify({"ok": False, "error": "collector timed out after 120s"}), 504
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)[:500]}), 500
    result = analyze_and_store(raw)
    return jsonify({"ok": True, "audit_id": result["audit_id"],
                    "hostname": result["hostname"],
                    "findings_count": len(result["findings"]),
                    "score": result["score"], "level": result["level"]})


@app.get("/api/ai-brief")
def api_ai_brief():
    aid, norm, findings, score, level, _ = _dashboard_context(_selected_audit_id())
    return jsonify(local_ai.brief(findings, norm.get("hostname", "host"), _prev_score(aid)))


@app.get("/api/ai-status")
def api_ai_status():
    """Live AI mode: online (LLM) or offline engine — powers the dashboard chip."""
    return jsonify(llm_client.status())


@app.post("/api/ai-chat")
def api_ai_chat():
    """Ask the AI a question about an audit (offline answers, LLM when online)."""
    data = request.get_json(force=True, silent=True) or {}
    question = (data.get("question") or "").strip()
    if not question:
        return jsonify({"error": "question is required"}), 400
    if len(question) > 500:
        return jsonify({"error": "question too long (max 500 chars)"}), 400
    try:
        aid = int(data.get("audit_id") or 0) or None
    except (TypeError, ValueError):
        aid = None
    aid, norm, findings, score, level, counts = _dashboard_context(aid)
    ctx = {"findings": findings, "host": norm.get("hostname", "host"),
           "score": score, "level": level, "counts": counts,
           "prev_score": _prev_score(aid)}
    return jsonify(ai_chat.answer(question, ctx))


@app.post("/api/ingest")
def api_ingest():
    raw = request.get_json(force=True, silent=True) or {}
    if "audit" in raw and isinstance(raw["audit"], dict):
        raw = raw["audit"]
    result = analyze_and_store(raw)
    return jsonify({"ok": True, "audit_id": result["audit_id"],
                    "findings_count": len(result["findings"])})


_SCRIPT_EXTS = {".ps1", ".psm1", ".py", ".bat", ".cmd", ".sh", ".js"}
_NONJSON_HEADS = (b"%PDF", b"<!DOC", b"<htm", b"<HTM", b"PK\x03\x04", b"\x89PNG",
                  b"\xff\xd8\xff", b"GIF8", b"MZ")


def _upload_error(message):
    if request.headers.get("X-Requested-With") == "XMLHttpRequest" or \
       request.accept_mimetypes.best == "application/json":
        return jsonify({"ok": False, "error": message}), 400
    return message, 400


@app.post("/upload")
def upload():
    f = request.files.get("file")
    if not f:
        return _upload_error("No file selected.")
    data = f.read()
    if not data:
        return _upload_error("File is empty — nothing to analyze.")
    name = (f.filename or "").lower()
    ext = Path(name).suffix
    if ext in _SCRIPT_EXTS:
        return _upload_error(
            "That is the collector script, not its output. Run it first to create "
            "audit.json:  powershell -ExecutionPolicy Bypass -File "
            "collectors\\Collect-SecureOpsAudit.ps1 -OutFile audit.json   "
            "— then upload that JSON, or use the⚡Run live collection button instead.")
    head = data[:16]
    if head.lstrip().startswith(b"\xef\xbb\xbf"):
        head = head.lstrip(b"\xef\xbb\xbf")
    if any(head.startswith(sig) for sig in _NONJSON_HEADS) or b"<html" in data[:512].lower():
        return _upload_error(
            f"'{f.filename}' is not a JSON file (binary/HTML content). Expected "
            "collector output — a .json file starting with {\"hostname\": ...}. "
            "Run Collect-SecureOpsAudit.ps1 or use⚡Run live collection.")
    try:
        raw = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _upload_error(
            f"'{f.filename}' is not valid JSON ({exc}). Expected collector output "
            '— a .json file starting with {"hostname": ...}. Run '
            "Collect-SecureOpsAudit.ps1 or use⚡Run live collection.")
    if isinstance(raw, dict) and "audit" in raw and isinstance(raw["audit"], dict):
        raw = raw["audit"]
    if not isinstance(raw, dict) or not any(
            k in raw for k in ("hostname", "events", "firewall", "users")):
        return _upload_error(
            "JSON parsed but has no 'hostname'/'events' — this does not look "
            "like Collect-SecureOpsAudit.ps1 output.")
    try:
        result = analyze_and_store(raw)
    except Exception as exc:
        return _upload_error(f"Could not analyze file: {exc}")
    return redirect(f"/?audit_id={result['audit_id']}")


@app.post("/api/analyze-sample")
def api_sample():
    result = analyze_and_store(load_sample())
    return jsonify({"ok": True, "audit_id": result["audit_id"],
                    "findings_count": len(result["findings"])})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)
