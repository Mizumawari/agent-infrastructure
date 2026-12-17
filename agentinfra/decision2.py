"""Gemini Decision 2 shadow evaluator client (advisory only, send-disabled by default).

First artifact for the provider-abstraction layer above jev-shadow: a bounded
client for the Google Decisions API (model ``gemini-decision-2``) mirroring the
jev-shadow controls (excerpt limits, secret tripwire, explicit response schema,
no retries). It is not wired into a service yet; deployment as a shadow
provider waits on API-key placement and tier/budget confirmation.

Official shape (https://aistudio.google.com/docs/decisions-api):
  POST https://generativelanguage.googleapis.com/v1beta/decisions
  header x-goog-api-key, body {model, input, questions}
  questions: noul (yes/no), choice (2-255), score (2-255 levels), max 1000.

The key is read from the environment only and never logged or returned.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

MODEL = "gemini-decision-2"
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/decisions"
KEY_ENV = "GEMINI_API_KEY"
MAX_INPUT_CHARS = 4000        # same excerpt bound as jev-shadow (design choice)
MAX_QUESTIONS = 1000          # official per-request cap
MAX_INSTRUCTIONS_CHARS = 1000
TIMEOUT_S = 30

_SECRET_RE = re.compile(
    r"(?:bearer\s+|sk-|AIza)[A-Za-z0-9_\-]{8,}"
    r"|(?:api[-_ ]?key|password|secret|token)\s*[:=]", re.I)
_QUESTION_ID = re.compile(r"[A-Za-z][A-Za-z0-9_:\-]{0,63}\Z")


def key_present(env=None):
    return bool((env or os.environ).get(KEY_ENV, "").strip())


def _key_usable(key):
    # A real API key is printable ASCII without spaces. Anything else is a
    # placeholder/mis-paste; refuse before it reaches a header or a log.
    return bool(key) and key.isascii() and not any(c.isspace() for c in key)


def validate_request(text, questions):
    """Return an error string, or None when the request may be sent."""
    if not isinstance(text, str) or not text.strip():
        return "input must be non-empty text"
    if len(text) > MAX_INPUT_CHARS:
        return f"input exceeds {MAX_INPUT_CHARS} chars"
    if _SECRET_RE.search(text):
        return "input tripped secret check"
    if not isinstance(questions, dict) or not questions:
        return "questions must be a non-empty object"
    if len(questions) > MAX_QUESTIONS:
        return f"questions exceed {MAX_QUESTIONS}"
    for qid, q in questions.items():
        if not _QUESTION_ID.match(qid):
            return f"invalid question id: {qid!r}"
        if not isinstance(q, dict):
            return f"question {qid} must be an object"
        qtype = q.get("type")
        if qtype not in ("noul", "choice", "score"):
            return f"question {qid} type must be noul/choice/score"
        instr = q.get("instructions", "")
        if not isinstance(instr, str) or len(instr) > MAX_INSTRUCTIONS_CHARS:
            return f"question {qid} instructions invalid"
        if _SECRET_RE.search(instr):
            return f"question {qid} tripped secret check"
        if qtype in ("choice", "score"):
            options = q.get("options") or q.get("criteria") or q.get("levels")
            if options is not None and not (2 <= len(options) <= 255):
                return f"question {qid} options must be 2-255"
    return None


def build_payload(text, questions):
    return {"model": MODEL, "input": text, "questions": questions}


def _sanitize_answers(raw, questions):
    """Keep only expected question ids with in-range numeric answers."""
    if not isinstance(raw, dict) or set(raw) != set(questions):
        return None
    out = {}
    for qid, ans in raw.items():
        if not isinstance(ans, dict):
            return None
        qtype = questions[qid]["type"]
        if ans.get("type", qtype) != qtype:
            return None
        if qtype == "noul":
            p = ans.get("noul")
            if type(p) not in (int, float) or not 0 <= p <= 1:
                return None
            out[qid] = {"type": "noul", "noul": float(p)}
        elif qtype == "choice":
            choice, conf = ans.get("choice"), ans.get("confidence")
            if not isinstance(choice, str) or type(conf) not in (int, float) \
                    or not 0 <= conf <= 1:
                return None
            out[qid] = {"type": "choice", "choice": choice, "confidence": float(conf)}
        else:  # score
            score, conf = ans.get("score"), ans.get("confidence")
            if type(score) not in (int, float) or type(conf) not in (int, float) \
                    or not 0 <= conf <= 1:
                return None
            out[qid] = {"type": "score", "score": float(score), "confidence": float(conf)}
    return out


def _default_transport(payload, key, timeout):
    req = urllib.request.Request(
        ENDPOINT, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
        method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read())


def evaluate(text, questions, *, send=False, env=None, transport=None, clock=time.time):
    """Shadow-evaluate one excerpt. Never raises; status distinguishes outcomes.

    send=False (default) validates and returns dry_run without any network use.
    """
    base = {"mode": "shadow", "provider": "gemini-decision-2", "model": MODEL}
    err = validate_request(text, questions)
    if err:
        return {**base, "status": "blocked", "error": err}
    if not send:
        return {**base, "status": "dry_run", "questions": sorted(questions)}
    key = (env or os.environ).get(KEY_ENV, "").strip()
    if not key:
        return {**base, "status": "missing_key"}
    if not _key_usable(key):
        return {**base, "status": "transport_config_error",
                "error": "API key value is not printable ASCII; check env file placement"}
    started = clock()
    try:
        status, body = (transport or _default_transport)(
            build_payload(text, questions), key, TIMEOUT_S)
    except urllib.error.HTTPError as e:
        return {**base, "status": "http_error", "code": e.code,
                "latency_ms": round((clock() - started) * 1000)}
    except TimeoutError:
        return {**base, "status": "timeout",
                "latency_ms": round((clock() - started) * 1000)}
    except Exception:  # noqa: BLE001 - transport failures are data, not crashes
        return {**base, "status": "transport_error",
                "latency_ms": round((clock() - started) * 1000)}
    latency = round((clock() - started) * 1000)
    if status != 200 or not isinstance(body, dict):
        return {**base, "status": "http_error", "code": status, "latency_ms": latency}
    if body.get("model", MODEL) != MODEL:
        return {**base, "status": "invalid_response", "latency_ms": latency}
    answers = _sanitize_answers(body.get("answers"), questions)
    if answers is None:
        return {**base, "status": "invalid_response", "latency_ms": latency}
    usage = body.get("usage") or {}
    tokens = usage.get("total_input_tokens")
    if tokens is not None and (type(tokens) is not int or tokens < 0):
        tokens = None
    return {**base, "status": "ok", "answers": answers,
            "input_tokens": tokens, "latency_ms": latency}
