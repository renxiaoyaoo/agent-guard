#!/bin/sh
# register-agent-key.sh: idempotently add a public key to authorized_keys.
# Usage: register-agent-key.sh <public-key-file|-> [authorized_keys-path]
# The key is supplied by the deployer; nothing is embedded in this script.
set -eu
SRC="${1:-}"; TARGET="${2:-$HOME/.ssh/authorized_keys}"
[ -n "$SRC" ] || { echo "usage: register-agent-key.sh <public-key-file|-> [authorized_keys]" >&2; exit 2; }
if [ "$SRC" = - ]; then KEY="$(cat)"; else KEY="$(cat "$SRC")"; fi
case "$KEY" in ssh-ed25519\ *|ssh-rsa\ *|ssh-ecdsa\ *) ;; *) echo "bad public key format" >&2; exit 2;; esac
mkdir -p "$(dirname "$TARGET")"; chmod 700 "$(dirname "$TARGET")"
touch "$TARGET"; chmod 600 "$TARGET"
if grep -qxF "$KEY" "$TARGET"; then
  echo "already registered, skipping"
else
  printf '%s\n' "$KEY" >> "$TARGET"
  echo "registered"
fi
printf '%s\n' "$KEY" > /tmp/.register-agent-key.$$
echo "fingerprint: $(ssh-keygen -lf /tmp/.register-agent-key.$$ | awk '{print $2}')"
rm -f /tmp/.register-agent-key.$$
