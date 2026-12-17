#!/bin/sh
# Jev batch relay wrapper (VPS): scan bridge mirror for Gemini batch
# requests, evaluate via jev-shadow, push changed results to Drive inbox.
# Waking Gemini ([LLAB-EVENT] via Gmail) is Muse's patrol job, not this.
set -eu
MIRROR=${JEV_BATCH_MIRROR:-/var/lib/learning-lab/mirror/hypotheses/jev-batch}
STATE=${JEV_BATCH_STATE:-/var/lib/jev-batch/state}
RESULTS=${JEV_BATCH_RESULTS:-/var/lib/jev-batch/results}
TOKEN_FILE=${JEV_BATCH_TOKEN_FILE:-/root/.agent-infra-jev-token}
REMOTE=${JEV_BATCH_REMOTE:-lab:}
mkdir -p "$STATE" "$RESULTS" "$RESULTS/.pushed"
chmod 700 /var/lib/jev-batch "$STATE" "$RESULTS" 2>/dev/null || true
if [ -d "$MIRROR" ]; then
  python3 -m agentinfra.jev_batch scan "$MIRROR" \
    --state-dir "$STATE" --out-dir "$RESULTS" --token-file "$TOKEN_FILE"
fi
for f in "$RESULTS"/*.results.json; do
  [ -e "$f" ] || continue
  name=$(basename "$f")
  hash=$(sha256sum "$f" | cut -d' ' -f1)
  marker="$RESULTS/.pushed/$name.sha256"
  if [ -f "$marker" ] && [ "$(cat "$marker")" = "$hash" ]; then
    continue
  fi
  # rclone config belongs to learninglab (0600); push as that user.
  runuser -u learninglab -- env \
    RCLONE_CONFIG=/var/lib/learning-lab/rclone.conf \
    XDG_CACHE_HOME=/var/lib/learning-lab/cache \
    rclone copyto "$f" "$REMOTE/inbox/jev-batch/$name" \
      --timeout 60s --contimeout 30s --low-level-retries 3
  printf '%s' "$hash" > "$marker"
  echo "jev-batch-relay: pushed inbox/jev-batch/$name"
done
