#!/bin/bash
# provision-agent.sh: create an agent account (root required).
# Usage: provision-agent.sh <agent-id> <tier1|tier2> [public-key]
#   tier1: member of the tier-1 group, regular bash, journal access,
#          rootless-container prerequisites (subuid/subgid + linger)
#   tier2: primary group is the tier-2 group, login shell is the sandbox
#          shell (sees only its home and the shared dir), no sudo
# Deployment parameters (environment):
#   AGENT_GUARD_TIER1_GROUP   default: tier1
#   AGENT_GUARD_TIER2_GROUP   default: tier2
#   AGENT_GUARD_SANDBOX_SHELL default: /usr/local/bin/agent-sandbox-shell
#   AGENT_GUARD_AUDIT_ROOT    default: /var/lib/agent-guard/sessions
#   AGENT_GUARD_WORK_SUBDIR   default: work
# The agent generates its own key pair; only the public key line is passed.
set -eu
ID="${1:-}"; TIER="${2:-}"; PUBKEY="${3:-}"
TIER1_GROUP="${AGENT_GUARD_TIER1_GROUP:-tier1}"
TIER2_GROUP="${AGENT_GUARD_TIER2_GROUP:-tier2}"
SANDBOX_SHELL="${AGENT_GUARD_SANDBOX_SHELL:-/usr/local/bin/agent-sandbox-shell}"
AUDIT_ROOT="${AGENT_GUARD_AUDIT_ROOT:-/var/lib/agent-guard/sessions}"
WORK_SUBDIR="${AGENT_GUARD_WORK_SUBDIR:-work}"
case "$ID" in ""|*[!A-Za-z0-9_-]*) echo "agent-id must be alphanumeric, _ or -" >&2; exit 2;; esac
case "$TIER" in tier1|tier2) ;; *) echo "tier must be tier1 or tier2" >&2; exit 2;; esac
id "$ID" >/dev/null 2>&1 && { echo "user $ID already exists" >&2; exit 2; }
if [ -n "$PUBKEY" ]; then
  case "$PUBKEY" in ssh-ed25519\ *|ssh-rsa\ *|ssh-ecdsa\ *) ;; *) echo "bad public key format" >&2; exit 2;; esac
fi
if [ "$TIER" = tier2 ]; then
  useradd -m -g "$TIER2_GROUP" -s "$SANDBOX_SHELL" "$ID"
else
  useradd -m -s /bin/bash -U "$ID"
  usermod -aG "$TIER1_GROUP" "$ID"
  usermod -aG systemd-journal "$ID"
  if ! grep -q "^$ID:" /etc/subuid; then
    start=$(( $(awk -F: '{s=$2+$3; if(s>m)m=s} END{print m+0}' /etc/subuid) ))
    [ "$start" -lt 100000 ] && start=100000
    echo "$ID:$start:65536" >> /etc/subuid
    echo "$ID:$start:65536" >> /etc/subgid
  fi
  loginctl enable-linger "$ID" || true
fi
# Key-only account: password field '*' means no password login but the
# account is not locked. Never use usermod -L here: '!' also blocks key login.
usermod -p '*' "$ID"
HOME_DIR="$(getent passwd "$ID" | cut -d: -f6)"
mkdir -p "$HOME_DIR/.ssh" "$HOME_DIR/$WORK_SUBDIR"
chmod 700 "$HOME_DIR" "$HOME_DIR/.ssh"
if [ -n "$PUBKEY" ]; then
  printf '%s\n' "$PUBKEY" > "$HOME_DIR/.ssh/authorized_keys"
  chmod 600 "$HOME_DIR/.ssh/authorized_keys"
  echo "key fingerprint: $(ssh-keygen -lf "$HOME_DIR/.ssh/authorized_keys" | awk '{print $2}')"
else
  echo "no public key given: install one before the agent connects"
fi
chown -R "$ID:$(id -gn "$ID")" "$HOME_DIR"
if [ "$TIER" = tier2 ]; then
  # Audit dir lives outside the shared tree, invisible in the sandbox;
  # the sandbox shell refuses login while it is missing.
  mkdir -p "$AUDIT_ROOT/$ID"
  chown "$ID:$TIER2_GROUP" "$AUDIT_ROOT/$ID"
  chmod 700 "$AUDIT_ROOT/$ID"
  echo "reminder: restrict egress for uid $(id -u "$ID") in the host firewall if required"
fi
echo "=== provisioned $ID ($TIER); revoke with: revoke-agent.sh $ID --yes ==="
