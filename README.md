# Agent Guard — review candidate

Group-based Linux SSH command restriction, structured sudo brokers, protected-tree audit rules, and one metadata watchdog with a pluggable alert transport. Python 3.11+ standard library; system OpenSSH, sudo, auditd and systemd are deployment prerequisites. No pip/npm dependencies or automatic package installation.

Read [DESIGN.md](DESIGN.md) and [RUNBOOK.md](RUNBOOK.md). External GitHub/Cloudflare permissions are specified separately in [EXTERNAL-TOOLS.md](EXTERNAL-TOOLS.md); that policy is design-only and is not enforced by the current code. This is a review candidate, not a certified sandbox or an automatically deployable hardening bundle. Rootful Docker passthrough is deliberately disabled. The optional rootless route is implemented but disabled until a per-UID daemon is provisioned and verified.

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile *.py
python3 render.py example.json /tmp/agent-guard-rendered
python3 tests/check_configs.py
```

The last check needs Linux, bubblewrap, ssh-keygen, sshd and visudo; it edits only temporary namespace fixtures. `render.py` creates files only. `accounts.py` plans by default; `--apply` is a separate reviewed administrative operation. Never execute it on a live host as part of tests.

Keep instance configuration, credentials, snapshots, generated configs and verification evidence outside this source directory. The renderer embeds only administrator-supplied identities and paths. Policy/schema changes must be reviewed, especially after a tool version changes.

## Agent account tools (`tools/`)

Deployment-parameterized tools for running tier-2 agents. Nothing
instance-specific is embedded: every path, group and command is supplied
by the deployer, and missing required parameters fail closed.

- `tools/sandbox-shell.py` — bubblewrap login shell. Install it as the
  tier-2 users' shell and point `AGENT_GUARD_CONFIG` (default
  `/etc/agent-guard/sandbox.json`) at a JSON file with required keys
  `shared_dir` and `audit_root`, plus optional `work_subdir`,
  `dns_server`, `extra_ro_binds`, `tool_wrappers` and `shim`
  (see the module docstring for exact formats).
- `tools/provision-agent.sh <id> <tier1|tier2> [public-key]` — create an
  agent account; group names, sandbox shell path, audit root and work
  subdirectory come from `AGENT_GUARD_*` environment variables.
- `tools/grant-permission.sh <id> <name> grant --run-as <user>
  --command <abs-path>` — one named, visudo-validated sudoers rule.
- `tools/revoke-agent.sh <id> --yes` — delete the account, keep audit logs.
- `tools/register-agent-key.sh <public-key-file|-> [authorized_keys]` —
  idempotent key registration; the key is always supplied by the deployer.

## License

MIT. See [LICENSE](LICENSE).
