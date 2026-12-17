#!/bin/bash
# grant-permission.sh: grant/revoke one named sudoers rule for an agent (root).
# Usage:
#   grant-permission.sh <agent-id> <name> grant --run-as <user> --command <abs-path>
#   grant-permission.sh <agent-id> <name> revoke
#   grant-permission.sh <agent-id> list
# The rule is exactly: <id> ALL=(<run-as>) NOPASSWD: <command>
# written to /etc/sudoers.d/<id>-<name> and validated with visudo;
# a failed validation rolls the file back.
set -eu
ID="${1:-}"; NAME="${2:-}"; ACTION="${3:-}"
case "$ID" in ""|*[!A-Za-z0-9_-]*) echo "agent-id must be alphanumeric, _ or -" >&2; exit 2;; esac
id "$ID" >/dev/null 2>&1 || { echo "user $ID does not exist" >&2; exit 2; }
if [ "$NAME" = list ]; then ls /etc/sudoers.d/"$ID"-* 2>/dev/null || echo "(no per-agent rules)"; exit 0; fi
case "$NAME" in ""|*[!A-Za-z0-9_-]*) echo "name must be alphanumeric, _ or -" >&2; exit 2;; esac
FILE="/etc/sudoers.d/$ID-$NAME"
case "$ACTION" in
  grant)
    shift 3; RUN_AS=""; COMMAND=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --run-as) RUN_AS="${2:-}"; shift 2;;
        --command) COMMAND="${2:-}"; shift 2;;
        *) echo "unknown argument $1" >&2; exit 2;;
      esac
    done
    [ -n "$RUN_AS" ] || { echo "--run-as is required" >&2; exit 2; }
    case "$COMMAND" in /*) ;; *) echo "--command must be an absolute path" >&2; exit 2;; esac
    case "$COMMAND" in *[[:space:]]*) echo "--command must not contain whitespace" >&2; exit 2;; esac
    printf '%s ALL=(%s) NOPASSWD: %s\n' "$ID" "$RUN_AS" "$COMMAND" > "$FILE"
    chmod 440 "$FILE"; chown root:root "$FILE"
    visudo -c >/dev/null || { rm -f "$FILE"; echo "visudo failed, rolled back" >&2; exit 1; }
    echo "granted $ID <- $NAME" ;;
  revoke)
    rm -f "$FILE"; visudo -c >/dev/null; echo "revoked $ID <- $NAME" ;;
  *) echo "action must be grant or revoke" >&2; exit 2 ;;
esac
