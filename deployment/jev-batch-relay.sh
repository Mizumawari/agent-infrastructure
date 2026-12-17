#!/bin/sh
# Jev batch relay wrapper (VPS): scan bridge mirror for Gemini batch
# requests, evaluate via jev-shadow, push changed results to Drive inbox.
# Waking Gemini ([LLAB-EVENT] via Gmail) is Muse's patrol job, not this.
set -u
MIRROR=${JEV_BATCH_MIRROR:-/var/lib/learning-lab/mirror/hypotheses/jev-batch}
STATE=${JEV_BATCH_STATE:-/var/lib/jev-batch/state}
RESULTS=${JEV_BATCH_RESULTS:-/var/lib/jev-batch/results}
# systemd LoadCredential path when run as a service; plain file otherwise.
TOKEN_FILE=${JEV_BATCH_TOKEN_FILE:-${CREDENTIALS_DIRECTORY:-/root}/jev-token}
[ -f "$TOKEN_FILE" ] || TOKEN_FILE=/root/.agent-infra-jev-token
REMOTE=${JEV_BATCH_REMOTE:-lab:}
mkdir -p "$STATE" "$RESULTS" "$RESULTS/.pushed"
# state: root-only. results: group-readable staging so learninglab can upload.
chmod 700 "$STATE" 2>/dev/null || true
chgrp learninglab /var/lib/jev-batch "$RESULTS" "$RESULTS/.pushed" 2>/dev/null || true
chmod 750 /var/lib/jev-batch 2>/dev/null || true
chmod 750 "$RESULTS" "$RESULTS/.pushed" 2>/dev/null || true
scan_rc=0
if [ -d "$MIRROR" ]; then
  # A malformed request file must not block publishing completed results.
  python3 -m agentinfra.jev_batch scan "$MIRROR" \
    --state-dir "$STATE" --out-dir "$RESULTS" --token-file "$TOKEN_FILE" \
    || scan_rc=$?
fi
for f in "$RESULTS"/*.results.json; do
  [ -e "$f" ] || continue
  name=$(basename "$f")
  hash=$(sha256sum "$f" | cut -d' ' -f1)
  marker="$RESULTS/.pushed/$name.sha256"
  if [ -f "$marker" ] && [ "$(cat "$marker")" = "$hash" ]; then
    continue
  fi
  chgrp learninglab "$f" 2>/dev/null || true
  chmod 640 "$f"
  # rclone config belongs to learninglab (0600); push as that user.
  if runuser -u learninglab -- env \
    RCLONE_CONFIG=/var/lib/learning-lab/rclone.conf \
    XDG_CACHE_HOME=/var/lib/learning-lab/cache \
    rclone copyto "$f" "$REMOTE/inbox/jev-batch/$name" \
      --timeout 60s --contimeout 30s --low-level-retries 3; then
    printf '%s' "$hash" > "$marker"
    echo "jev-batch-relay: pushed inbox/jev-batch/$name"
  else
    scan_rc=1
    echo "jev-batch-relay: upload failed for $name (will retry)" >&2
  fi
done
exit "$scan_rc"
