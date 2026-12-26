"""Single-issuer work locks: canonical keys and seat eligibility.

The lock is a mechanical duplicate-delegation guard, not proof of seat
identity beyond the authenticated token/client, and not proof the work is
correct. Relay trial restart is a separate owner decision; nothing here
restarts it.
"""
import os
import re
import unicodedata

# Fixed action vocabulary (audit G3). Synonyms outside this table are
# rejected rather than becoming a separate key by accident. Actions in
# PARALLEL_ACTIONS may run in parallel on the same target because they are
# different keys; assign/monitor are issuer bookkeeping actions.
PARALLEL_ACTIONS = ("implement", "verify", "audit", "adopt", "integrate", "fix", "execute")
ACTIONS = frozenset(PARALLEL_ACTIONS + ("assign", "monitor"))

ACTION_ALIASES = {
    "実装": "implement",
    "確認": "verify", "検証": "verify", "再確認": "verify", "レビュー": "verify",
    "check": "verify", "review": "verify", "recheck": "verify",
    "監査": "audit",
    "採否": "adopt", "判断": "adopt",
    "統合": "integrate",
    "修正": "fix",
    "実行": "execute",
    "分担": "assign",
    "停滞監視": "monitor",
}

# Direct handoff is allowed only for seats whose lock round-trip has been
# measured. The built-in registry therefore contains only the internal
# issuer seat. External seats are added one at a time through deployment
# configuration (see direct_seats_from_env / gateway --lock-direct-seat)
# for their measurement round-trip, and stay registered only if it passes;
# clients.json "locks": true without a registry entry is a startup error.
# Everyone else stays issuer-mediated. Quarantine is never included.
DIRECT_SEATS = frozenset({"muse"})
ISSUER_MEDIATED = frozenset({
    "Codex", "Claude Code", "Gemini", "ChatGPT Work", "duet", "あわい",
    "Grok管理", "hello", "dot",
})

# Server-fixed reclaim grace (audit G1): never client input.
GRACE_S = 3600
# request_id duplicate window (audit G2): response-loss retries only.
REQUEST_ID_WINDOW_S = 300

_REPO = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
_REPO_NUM = re.compile(
    rf"^(?:(?P<owner>{_REPO})\s*/\s*)?(?P<repo>{_REPO})\s*#\s*(?P<num>[0-9]+)$")
_PR_NUM = re.compile(r"^(?:PR|Issue)\s*#?\s*(?P<num>[0-9]+)$", re.I | re.ASCII)
_HASH_NUM = re.compile(r"^#\s*(?P<num>[0-9]+)$")
_GITHUB_URL = re.compile(
    rf"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>{_REPO})/(?P<repo>{_REPO}?)(?i:\.git)?"
    rf"/(?:pull|issues)/(?P<num>[0-9]+)(?:[/?#].*)?$", re.I | re.ASCII)
_GITHUB_REPO_URL = re.compile(
    rf"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>{_REPO})/(?P<repo>{_REPO}?)(?i:\.git)?/?$",
    re.I | re.ASCII)
_SSH_REPO = re.compile(rf"^git@github\.com:(?P<owner>{_REPO})/(?P<repo>{_REPO}?)(?i:\.git)?$", re.I | re.ASCII)
_SLUG = re.compile(r"^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*$")
_SCOPE = re.compile(r"^[a-z0-9]+(?:[._=@,;+-][a-z0-9]+)*$")
_ATTEMPT = re.compile(r"^[0-9a-f]{32}$")


def _clean(value, field, limit=200):
    if not isinstance(value, str):
        raise ValueError(f"invalid {field}")
    value = unicodedata.normalize("NFKC", value).strip()
    value = re.sub(r"\s+", " ", value)
    if not value or len(value) > limit or any(c in value for c in "\r\n\0"):
        raise ValueError(f"invalid {field}")
    return value


def _repo_name(value):
    """Canonical repo slug from repo / owner/repo / URL / .git spellings."""
    raw = _clean(value, "repo", 200).replace("＃", "#")
    owner = None
    for pattern in (_GITHUB_REPO_URL, _SSH_REPO):
        m = pattern.match(raw)
        if m:
            owner, repo = m.group("owner").lower(), m.group("repo").lower()
            break
    else:
        m = re.fullmatch(rf"(?:(?P<owner>{_REPO})\s*/\s*)?(?P<repo>{_REPO})", raw)
        if not m:
            raise ValueError("invalid repo")
        owner = m.group("owner").lower() if m.group("owner") else None
        repo = m.group("repo").lower()
    repo = re.sub(r"(\.git)+$", "", repo)
    if not repo:
        raise ValueError("invalid repo")
    return f"{owner}/{repo}" if owner and repo in ("pr", "issue") else repo


def _bounded_target(value):
    # Canonical form must re-parse: keep it inside the input limit.
    if len(value) > 200:
        raise ValueError("invalid target")
    return value


def canonical_target(value, repo_hint=None):
    """One spelling per target; unrecognised shapes are rejected (G3).

    Repo targets canonicalise to ``repo#123``: owner presence, GitHub
    pull/issue URLs, whitespace around ``#``/``/`` and a ``.git`` suffix
    all collapse. ``PR85``/``#85`` need an explicit repo (in the value or
    via repo_hint); a bare number is ambiguous and rejected rather than
    guessed. Non-repo targets must be plain slugs (``a77-e2``); anything
    else (paths, other URLs, free text) is rejected so an unlisted alias
    cannot silently become a second key. A repo_hint that disagrees with
    a repo already in the target is rejected, not split.
    """
    raw = _clean(value, "target").replace("＃", "#")
    hint = _repo_name(repo_hint) if repo_hint is not None else None

    m = _GITHUB_URL.match(raw)
    if m:
        repo = re.sub(r"(\.git)+$", "", m.group("repo").lower())
        if repo in ("pr", "issue"):
            repo = f"{m.group('owner').lower()}/{repo}"
        num = int(m.group("num"))
    else:
        m = _PR_NUM.match(raw) or _HASH_NUM.match(raw)
        if m:
            if hint is None or hint in ("pr", "issue"):
                raise ValueError("target needs a repo")
            return _bounded_target(f"{hint}#{int(m.group('num'))}")
        m = _REPO_NUM.match(raw)
        if m:
            repo = re.sub(r"(\.git)+$", "", m.group("repo").lower())
            num = int(m.group("num"))
            if not repo:
                raise ValueError("invalid target")
            # A literal repo named pr/issue is indistinguishable from the
            # PR/Issue shorthand unless the hint names it explicitly; with
            # an owner the canonical form keeps it (idempotent).
            if repo in ("pr", "issue"):
                if m.group("owner"):
                    repo = f"{m.group('owner').lower()}/{repo}"
                elif hint != repo:
                    if hint is None or hint in ("pr", "issue"):
                        raise ValueError("target needs a repo")
                    return _bounded_target(f"{hint}#{num}")
                else:
                    raise ValueError("reserved repo name needs an owner")
        elif _SLUG.match(raw) and any(c.isalpha() for c in raw):
            if hint is not None:
                raise ValueError("repo hint with non-repo target")
            return raw.lower().replace("_", "-")
        else:
            raise ValueError("invalid target")
    if hint is not None and hint != repo:
        raise ValueError("repo hint disagrees with target")
    return _bounded_target(f"{repo}#{num}")


def canonical_action(value):
    raw = _clean(value, "action", 64)
    action = ACTION_ALIASES.get(raw, ACTION_ALIASES.get(raw.lower(), raw.lower()))
    if action not in ACTIONS:
        raise ValueError("unknown action")
    return action


def canonical_scope(value):
    """Identity scope under a fixed grammar (G3).

    Empty means the whole target. Dash variants, ``:`` vs ``=``,
    whitespace around separators and ``_`` vs ``-`` collapse; anything
    outside the grammar is rejected instead of minting a distinct key.
    """
    if value is None or value == "":
        return ""
    raw = _clean(value, "scope").lower()
    raw = re.sub(r"[‐‑‒–—―−]", "-", raw)
    raw = raw.replace(":", "=").replace("_", "-")
    raw = re.sub(r"\s*([._=@,;+-])\s*", r"\1", raw)
    raw = re.sub(r"-{2,}", "-", raw)
    raw = re.sub(r"={2,}", "=", raw)
    if not _SCOPE.match(raw):
        raise ValueError("invalid scope")
    return raw


def lock_key(target, action, scope="", repo_hint=None):
    return "\0".join((canonical_target(target, repo_hint),
                      canonical_action(action),
                      canonical_scope(scope)))


def valid_attempt_id(value):
    return isinstance(value, str) and bool(_ATTEMPT.fullmatch(value))


def valid_fencing(value):
    return type(value) is int and 1 <= value <= 2**62


def direct_eligible(seat, registry=None):
    return seat in (DIRECT_SEATS if registry is None else registry)


def direct_seats_from_env(env=None):
    """Deployment registry: built-in measured seats plus configured ones.

    ``AGENT_INFRA_LOCK_DIRECT_SEATS`` is a comma-separated list of seat
    names (``ext:<client>`` for gateway clients). It is how a seat is
    registered for its measurement round-trip and, if that passes, kept;
    it is never populated from client input.
    """
    env = os.environ if env is None else env
    raw = env.get("AGENT_INFRA_LOCK_DIRECT_SEATS", "")
    seats = {s.strip() for s in raw.split(",") if s.strip()}
    for seat in seats:
        if not re.fullmatch(r"(?:ext:)?[a-z][a-z0-9-]{0,63}", seat):
            raise ValueError("invalid direct lock seat in configuration")
    return DIRECT_SEATS | seats
