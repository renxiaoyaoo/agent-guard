#!/bin/bash
# revoke-agent.sh: kill processes, delete the user, home and sudoers rules.
# Audit logs under $AGENT_GUARD_AUDIT_ROOT/<id> are kept for traceability.
# Usage: revoke-agent.sh <agent-id> --yes   (root required)
# Protected accounts: root plus $AGENT_GUARD_PROTECTED_USERS (comma list).
set -eu
ID="${1:-}"; CONFIRM="${2:-}"
AUDIT_ROOT="${AGENT_GUARD_AUDIT_ROOT:-/var/lib/agent-guard/sessions}"
case "$ID" in ""|*[!A-Za-z0-9_-]*) echo "agent-id must be alphanumeric, _ or -" >&2; exit 2;; esac
[ "$CONFIRM" = --yes ] || { echo "refusing without --yes" >&2; exit 2; }
case ",root,${AGENT_GUARD_PROTECTED_USERS:-}," in
  *",$ID,"*) echo "protected account $ID" >&2; exit 2;;
esac
id "$ID" >/dev/null 2>&1 || { echo "user $ID does not exist" >&2; exit 2; }
pkill -u "$ID" 2>/dev/null || true
userdel -r "$ID" || echo "userdel nonzero, continuing cleanup"
rm -f /etc/sudoers.d/"$ID"-*
visudo -c >/dev/null
echo "=== $ID revoked (audit logs kept under $AUDIT_ROOT/$ID); remove its key from any jump hosts ==="
