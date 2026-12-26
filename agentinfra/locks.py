"""Single-issuer work locks: canonical keys and seat eligibility.

The lock is a mechanical duplicate-delegation guard, not proof of seat
identity beyond the authenticated token/client, and not proof the work is
correct. Relay trial restart is a separate owner decision; nothing here
restarts it.
"""
import re
import unicodedata

# Actions that may run in parallel on the same target because they are
# different keys. Anything not listed still gets its own key; this list is
# the explicit enumeration audit M2 asks for, not an allow-list.
PARALLEL_ACTIONS = ("implement", "verify", "audit", "adopt", "integrate", "fix", "execute")

ACTION_ALIASES = {
    "実装": "implement", "確認": "verify", "検証": "verify", "監査": "audit",
    "採否": "adopt", "判断": "adopt", "統合": "integrate", "修正": "fix",
    "実行": "execute", "分担": "assign", "停滞監視": "monitor",
}

# Direct handoff is allowed only for seats that can authenticate to the
# lock store, check before starting and stop, heartbeat, and release, with
# a unique seat name. Everyone else stays issuer-mediated. Quarantine is
# never included. This registry is deliberately conservative: a seat is
# added only after its lock round-trip is measured, not by analogy.
DIRECT_SEATS = frozenset({"muse", "ext:hello", "ext:dot", "ext:grok"})
ISSUER_MEDIATED = frozenset({
    "Codex", "Claude Code", "Gemini", "ChatGPT Work", "duet", "あわい",
    "Grok管理", "hello", "dot",
})

_REPO_NUM = re.compile(r"^(?P<repo>[A-Za-z0-9_.-]+)#(?P<num>[0-9]+)$")
_PR_NUM = re.compile(r"^(?:PR|Issue)\s*#?\s*(?P<num>[0-9]+)$", re.I)
_HASH_NUM = re.compile(r"^#(?P<num>[0-9]+)$")


def _clean(value, field, limit=200):
    if not isinstance(value, str):
        raise ValueError(f"invalid {field}")
    value = unicodedata.normalize("NFKC", value).strip()
    value = re.sub(r"\s+", " ", value)
    if not value or len(value) > limit or any(c in value for c in "\r\n\0"):
        raise ValueError(f"invalid {field}")
    return value


def canonical_target(value, repo_hint=None):
    """One spelling per target: `repo#123` when a repo is known.

    Aliases such as `PR85`, `PR #85` and `bot-workspace#85` collapse only
    when the repo is supplied (in the value or via repo_hint); a bare
    number without a repo stays distinct rather than guessing.
    """
    raw = _clean(value, "target").replace("＃", "#")
    if repo_hint is not None and (not isinstance(repo_hint, str) or len(repo_hint) > 100
                                  or any(c.isspace() for c in repo_hint)):
        raise ValueError("invalid repo")
    hint = (repo_hint or "").lower()
    # Literal repo named pr/issue: only the explicit hint disambiguates.
    m = _REPO_NUM.match(raw)
    if m and m.group("repo").lower() in ("pr", "issue") and hint == m.group("repo").lower():
        return f"{hint}#{int(m.group('num'))}"
    # PR/Issue forms first: "PR#85" must not parse as repo "pr" (Codex counterexample).
    m = _PR_NUM.match(raw) or _HASH_NUM.match(raw)
    if m:
        return f"{hint}#{int(m.group('num'))}" if hint else f"#{int(m.group('num'))}"
    m = _REPO_NUM.match(raw)
    if m:
        return f"{m.group('repo').lower()}#{int(m.group('num'))}"
    return raw.lower()


def canonical_action(value):
    raw = _clean(value, "action", 64)
    return ACTION_ALIASES.get(raw, raw.lower())


def canonical_scope(value):
    """Identity scope: version/range that makes work the same or different.

    Empty means the whole target. A changed head is a different scope only
    when the issuer says so explicitly; replacement of an old lock is a
    recorded handover, never a silent parallel acquire (see docs).
    """
    if value is None or value == "":
        return ""
    return _clean(value, "scope").lower()


def lock_key(target, action, scope="", repo_hint=None):
    return "\0".join((canonical_target(target, repo_hint),
                      canonical_action(action),
                      canonical_scope(scope)))


def direct_eligible(seat):
    return seat in DIRECT_SEATS
