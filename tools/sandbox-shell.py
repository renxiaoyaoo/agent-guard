#!/usr/bin/env python3
"""agent-guard sandbox shell: bubblewrap login shell for tier-2 agents.

The agent sees only its home directory and one shared directory. Session
typescripts are written outside the sandbox to a per-user audit directory;
if that directory is missing or unwritable, login is refused (fail-closed).
Network is inherited from the host; restrict egress per-UID with host
firewall rules if needed.

All deployment-specific values come from a JSON config file, never from
this source. Config path: $AGENT_GUARD_CONFIG, default
/etc/agent-guard/sandbox.json. Required keys:
  shared_dir   absolute path of the shared directory bound into the sandbox
  audit_root   absolute path; per-user subdirectories hold typescripts
Optional keys:
  work_subdir  scratch dir created in the agent home (default "work")
  dns_server   if set, the sandbox resolv.conf points at this nameserver;
               otherwise the host /etc/resolv.conf is bound read-only
  extra_ro_binds  list of absolute paths bound read-only at the same path
  tool_wrappers   {command: {"path": abs path, "run_as": user}} commands
               intercepted outside the sandbox and run via sudo -u <user>;
               sudoers must allow exactly those commands
  shim         {"source": abs path, "target": abs path} file bound
               read-only inside the sandbox (e.g. a hint shim)

Robustness notes (learned in production):
  - The environment is scrubbed to a whitelist with per-value length caps
    before exec; SSH clients can inject arbitrarily large environments and
    an oversized exec fails with E2BIG, breaking the login chain.
  - Overlong commands skip script(1) (single-argument limit) and run
    directly with an audit stub recording length and hash, not content.
  - If script(1) itself fails to exec, fall back to direct execution with
    a diagnostic stub; audit wrapping must never break login itself.
    A missing audit directory still refuses login.
"""
import hashlib, json, os, pwd, resource, shlex, sys, time

CONFIG_PATH = os.environ.get("AGENT_GUARD_CONFIG", "/etc/agent-guard/sandbox.json")


def load_config(path=CONFIG_PATH):
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit(f"agent-sandbox-shell: cannot read config {path}: {e}")
    missing = [k for k in ("shared_dir", "audit_root") if not cfg.get(k)]
    if missing:
        raise SystemExit(
            f"agent-sandbox-shell: config {path} missing required keys: "
            + ", ".join(missing))
    return cfg
# Binary transfer commands must not be wrapped in a typescript (it would
# corrupt the protocol stream); record an audit stub only.
BINARY_CMDS = ("scp", "rsync", "sftp-server", "internal-sftp")
# Environment whitelist after scrubbing; LC_* kept with the same cap.
ENV_KEEP = ("TERM", "LANG", "COLORTERM", "NO_COLOR", "SSH_AUTH_SOCK",
            "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")
ENV_MAX = 512          # per-value cap (bytes)
CMD_MAX_FOR_SCRIPT = 32768  # longer commands skip script -c


def clean_env(user, home):
    env = {"HOME": home, "USER": user, "LOGNAME": user,
           "PATH": "/usr/local/bin:/usr/bin:/bin",
           "SHELL": "/bin/bash"}
    for k, v in os.environ.items():
        if k in ENV_KEEP or k.startswith("LC_"):
            if len(v) <= ENV_MAX:
                env[k] = v
    return env


def env_diag():
    # Record names and lengths only, never values (may hold credentials).
    items = sorted((f"{k}={len(v)}" for k, v in os.environ.items()),
                   key=lambda s: -int(s.rsplit("=", 1)[1]))
    try:
        stack = resource.getrlimit(resource.RLIMIT_STACK)[0]
    except Exception:
        stack = "?"
    return (f"env_count={len(items)} env_bytes="
            f"{sum(len(k) + len(v) + 2 for k, v in os.environ.items())} "
            f"stack_rlimit={stack} top=" + ",".join(items[:8]))


def main():
    cfg = load_config()
    pw = pwd.getpwuid(os.getuid())
    user, home = pw.pw_name, pw.pw_dir
    work = os.path.join(home, cfg.get("work_subdir", "work"))
    os.makedirs(work, exist_ok=True)
    if cfg.get("dns_server"):
        resolv = os.path.join(home, ".agent-resolv.conf")
        with open(resolv, "w") as f:
            f.write(f"nameserver {cfg['dns_server']}\n")
    else:
        resolv = "/etc/resolv.conf"

    sessions = os.path.join(cfg["audit_root"], user)
    if not os.path.isdir(sessions) or not os.access(sessions, os.W_OK | os.X_OK):
        print(f"agent-sandbox-shell: audit dir unavailable {sessions}, refusing login",
              file=sys.stderr)
        sys.exit(1)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    typescript = os.path.join(sessions, f"{stamp}-{os.getpid()}.log")
    env = clean_env(user, home)

    # sshd calls non-interactive commands as `shell -c <command>`;
    # SSH_ORIGINAL_COMMAND appears under ForceCommand. Accept both.
    cmd = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if not cmd and len(sys.argv) >= 3 and sys.argv[1] == "-c":
        cmd = sys.argv[2]
    inner = ["/bin/bash", "-l"] + (["-c", cmd] if cmd else [])

    args = [
        "/usr/bin/bwrap",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/sbin", "/sbin",
        "--ro-bind", "/etc/passwd", "/etc/passwd",
        "--ro-bind", "/etc/group", "/etc/group",
        "--ro-bind", resolv, "/etc/resolv.conf",
        "--ro-bind-try", "/etc/ssl", "/etc/ssl",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--bind", home, home,
        "--bind", cfg["shared_dir"], cfg["shared_dir"],
        "--chdir", home,
        "--setenv", "HOME", home,
        "--setenv", "USER", user,
        "--setenv", "AGENT_ID", user,
        "--setenv", "AGENT_WORK", work,
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--die-with-parent",
        "--unshare-pid", "--unshare-uts", "--unshare-ipc",
        # No --unshare-net: LAN access stays; restrict egress on the host.
    ]
    sock = env.get("SSH_AUTH_SOCK")
    if sock and os.path.exists(sock):
        args += ["--bind", sock, sock, "--setenv", "SSH_AUTH_SOCK", sock]
    for extra in cfg.get("extra_ro_binds", []):
        args += ["--ro-bind-try", extra, extra]
    shim = cfg.get("shim") or {}
    if shim.get("source") and shim.get("target") and os.path.exists(shim["source"]):
        args += ["--ro-bind", shim["source"], shim["target"]]
    args += ["--"] + inner

    os.umask(0o027)

    def stub(note):
        with open(typescript, "x") as f:
            f.write(f"{stamp} user={user} {note}\n")

    try:
        parts = shlex.split(cmd) if cmd else []
    except ValueError:
        parts = []
    first = parts[0].rsplit("/", 1)[-1] if parts else ""
    wrappers = cfg.get("tool_wrappers") or {}
    if first in wrappers:
        # Tool wrapper: forward arguments verbatim (no shell) outside the
        # sandbox; sudoers must allow exactly this command for this user.
        spec = wrappers[first]
        stub(f"tool-wrapper: {cmd}")
        os.execve("/usr/bin/sudo",
                  ["sudo", "-n", "-u", spec["run_as"], spec["path"]] + parts[1:],
                  env)
    if first in BINARY_CMDS:
        # Audit stub only; the protocol stream passes through untouched.
        stub(f"binary-cmd: {cmd}")
        os.execve(args[0], args, env)
    if os.environ.get("AGENT_GUARD_NO_TYPESCRIPT") == "1":
        # Local debugging only; production sshd must not set this.
        stub(f"typescript-disabled cmd: {cmd}")
        os.execve(args[0], args, env)
    if len(cmd) > CMD_MAX_FOR_SCRIPT:
        # Overlong command: script -c would exceed ARG_MAX. Run directly;
        # the stub records length and hash, not content.
        stub(f"long-cmd direct-exec len={len(cmd)} "
             f"sha256={hashlib.sha256(cmd.encode()).hexdigest()}")
        os.execve(args[0], args, env)
    script_cmd = " ".join(shlex.quote(a) for a in args)
    try:
        os.execve("/usr/bin/script",
                  ["script", "-qec", script_cmd, typescript], env)
    except OSError as e:
        # Audit wrapping must not break login: leave a diagnostic stub and
        # run the sandbox directly (stub only, no full typescript).
        try:
            stub(f"script-exec-failed errno={e.errno} {e.strerror} "
                 f"{env_diag()} cmd_len={len(cmd)}; direct-exec fallback")
        except OSError:
            pass
        os.execve(args[0], args, env)


if __name__ == "__main__":
    main()
