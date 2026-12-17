#!/usr/bin/env bash
# provision.sh — runs ON THE HOST. Copies remote-provision.sh and the
# app's own source (incl. the Node/jsdom review bot, the nginx config,
# and the request-smuggling backend) into the VM and runs it there.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2216
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

echo "== Waiting for SSH =="
for i in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" "$HOST" 'echo ok' >/dev/null 2>&1; then
    echo "SSH is up."
    break
  fi
  sleep 5
  [ "$i" -eq 60 ] && { echo "VM never came up over SSH after 5 minutes." >&2; exit 1; }
done

echo "== Waiting for cloud-init to fully finish =="
# Exit code 2 from cloud-init means "done, but with a recoverable
# error" (e.g. a transient apt mirror hiccup on the VERY first boot,
# before networking has fully settled) -- status is still "done", and
# remote-provision.sh runs its own apt-get update immediately anyway,
# so that's not fatal here. Only treat a genuine failure (anything
# else nonzero) as fatal.
set +e
ssh "${SSH_OPTS[@]}" "$HOST" 'sudo cloud-init status --wait'
CI_STATUS=$?
set -e
if [ "$CI_STATUS" -ne 0 ] && [ "$CI_STATUS" -ne 2 ]; then
  echo "cloud-init failed with exit code $CI_STATUS" >&2
  exit 1
fi

RELEASE_SECRET=$(cat ../organizer/release-secret.txt)

echo "== Copying app source + bot + backend + nginx config + flag generator =="
ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p /tmp/app-src/templates /tmp/bot-src /tmp/backend-src /tmp/nginx-src'
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/app/app.py "$HOST:/tmp/app-src/app.py"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/app/templates/*.html "$HOST:/tmp/app-src/templates/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/bot/run_bot.js ../docker/bot/package.json "$HOST:/tmp/bot-src/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/backend/smuggle_backend.py "$HOST:/tmp/backend-src/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/nginx/identity-overhaul.conf "$HOST:/tmp/nginx-src/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  scripts/remote-provision.sh ../flags/generate_flags.py "$HOST:/tmp/"

echo "== Running remote-provision.sh =="
# RELEASE_SECRET is passed over the SSH session's environment only --
# never written into remote-provision.sh itself (that file is public).
ssh "${SSH_OPTS[@]}" "$HOST" "RELEASE_SECRET='$RELEASE_SECRET' bash /tmp/remote-provision.sh"

echo "Done. Next: ./scripts/verify.sh"
