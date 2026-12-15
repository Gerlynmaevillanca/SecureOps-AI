"""Unified LLM client — the AI runs online AND offline, switching dynamically.

Every AI call in SecureOps AI goes through this module so behaviour is
consistent:

Modes (``AI_MODE`` env var):

===============  ==========================================================
auto (default)   Use the LLM when an endpoint/key is configured. On ANY
                 failure (no internet, bad key, timeout, refused) fall back
                 to the offline engine immediately — the UI never hangs.
offline          Never call out. Pure local engine (air-gapped VM demo).
online           Prefer the LLM; still falls back safely if it fails.
===============  ==========================================================

Configuration:

- ``OPENAI_API_KEY``   — enables the hosted OpenAI API.
- ``OPENAI_BASE_URL``  — any OpenAI-compatible server (Ollama, LM Studio,
  vLLM, corporate proxy). A local model therefore counts as "online"
  without leaving the lab. Default: https://api.openai.com/v1
- ``OPENAI_MODEL``     — model name (default gpt-4o-mini).
- ``LLM_TIMEOUT``      — seconds before giving up (default 8; fail fast so
  a broken connection can never stall the dashboard).

After a failure the client sleeps for ``_NEG_TTL`` seconds (default 60)
before retrying, so a dead endpoint costs one short timeout per minute,
not one per page render.

Thread-safe; ``status()`` feeds the dashboard's mode indicator.
"""
import json
import os
import threading
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

DEFAULT_BASE = "https://api.openai.com/v1"
_NEG_TTL = 60.0  # seconds to skip the LLM after a failure

_lock = threading.Lock()
_state = {
    "skip_until": 0.0,
    "last_error": None,
    "last_success": None,
    "calls": 0,
    "failures": 0,
}


def mode():
    """auto | offline | online (unknown values -> auto)."""
    m = (os.environ.get("AI_MODE") or "auto").strip().lower()
    return m if m in ("auto", "offline", "online") else "auto"


def model():
    return os.environ.get("OPENAI_MODEL", "gpt-4o-mini")


def base_url():
    return (os.environ.get("OPENAI_BASE_URL") or DEFAULT_BASE).rstrip("/")


def has_key():
    return bool(os.environ.get("OPENAI_API_KEY"))


def is_custom_endpoint():
    """True when OPENAI_BASE_URL points somewhere other than hosted OpenAI."""
    return bool(os.environ.get("OPENAI_BASE_URL", "").strip())


def configured():
    """An LLM endpoint is configured (hosted key OR custom/local server)."""
    return has_key() or is_custom_endpoint()


def _cooling_down():
    return time.time() < _state["skip_until"]


def available():
    """True when an LLM call may be attempted right now."""
    if mode() == "offline":
        return False
    if not configured():
        return False
    with _lock:
        return not _cooling_down()


def status():
    """JSON-safe snapshot for /api/ai-status and the dashboard chip."""
    m = mode()
    if m == "offline":
        state, label = "offline", "🟡 offline mode forced (AI_MODE=offline)"
    elif not configured():
        state, label = "offline", "🟡 offline engine · no API key set"
    elif _cooling_down():
        state = "offline"
        label = "🟡 offline fallback · LLM unreachable (retrying soon)"
    else:
        state = "online"
        endpoint = "local model" if is_custom_endpoint() else "OpenAI"
        label = f"🟢 LLM online · {model()} ({endpoint})"
    with _lock:
        err = _state["last_error"]
        ok = _state["last_success"]
        calls, fails = _state["calls"], _state["failures"]
    return {
        "mode": m,
        "state": state,
        "label": label,
        "model": model(),
        "endpoint": base_url(),
        "configured": configured(),
        "cooldown_active": _cooling_down(),
        "last_error": err,
        "last_success": ok,
        "calls": calls,
        "failures": fails,
    }


def _record_failure(exc):
    with _lock:
        _state["failures"] += 1
        _state["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
        _state["skip_until"] = time.time() + _NEG_TTL


def _record_success():
    with _lock:
        _state["calls"] += 1
        _state["last_success"] = time.strftime("%Y-%m-%d %H:%M:%S")
        _state["last_error"] = None
        _state["skip_until"] = 0.0


def chat(messages, max_tokens=220):
    """Best-effort chat completion. Returns str or None — never raises,
    never blocks longer than the configured timeout."""
    if not available():
        return None
    key = os.environ.get("OPENAI_API_KEY") or "local"  # local servers ignore it
    body = json.dumps({
        "model": model(),
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": 0.2,
    }).encode()
    req = Request(base_url() + "/chat/completions", data=body, headers={
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    })
    timeout = float(os.environ.get("LLM_TIMEOUT", "8"))
    try:
        with urlopen(req, timeout=timeout) as r:
            data = json.load(r)
        text = data["choices"][0]["message"]["content"].strip()
        if not text:
            raise ValueError("empty LLM response")
        _record_success()
        return text
    except (HTTPError, URLError, TimeoutError, OSError, ValueError,
            KeyError, IndexError) as exc:
        with _lock:
            _state["calls"] += 1
        _record_failure(exc)
        return None


def reset():
    """Forget cooldown/errors (used by tests and the status endpoint)."""
    with _lock:
        _state.update(skip_until=0.0, last_error=None, last_success=None,
                      calls=0, failures=0)
