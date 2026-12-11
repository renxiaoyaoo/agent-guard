#!/usr/bin/python3
"""Render only, never installs or reloads host configuration."""
import argparse
import json
from pathlib import Path
import re
import shlex


def render(c):
    for k in ("trusted_group", "restricted_group", "run_as"):
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", c[k]):
            raise ValueError("invalid identity")
    if c["trusted_group"] == c["restricted_group"]:
        raise ValueError("groups must differ")
    for p in [c["bin_dir"], c["library"], *c["audit_exec"], *[x["path"] for x in c["protected"]]]:
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", p) or ".." in Path(p).parts or p == "/":
            raise ValueError("unsafe configuration path")
    for tool in c["tools"]:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}",tool) or tool in ("ssh","shell","deliver"):
            raise ValueError("unsafe/reserved tool name")
    bindir, library = c["bin_dir"], c["library"]
    ssh = f"""# Install at END of the main config, after all global directives.
Match Group {c['restricted_group']}
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ForceCommand {bindir}/guard-ssh
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitUserRC no
    AllowAgentForwarding yes
    MaxSessions 1
Match all
"""
    sudo = "# No arguments: request is bounded JSON on stdin, checked by each broker.\n"
    for tool in c["tools"]:
        sudo += f'%{c["restricted_group"]} ALL=({c["run_as"]}) NOPASSWD: {bindir}/guard-{tool} ""\n'
    sudo += f'%{c["trusted_group"]} ALL=(root) NOPASSWD: {bindir}/safe-docker ""\n'
    rules = []
    for arch in c["audit_arches"]:
        if arch not in ("b64", "b32", "aarch64"):
            raise ValueError("unsupported audit architecture")
        for item in c["protected"]:
            if item["kind"] not in ("dir", "file"):
                raise ValueError("unknown protected kind")
            field = "dir" if item["kind"] == "dir" else "path"
            # perm=a includes chmod/chown and ACL/xattr changes, independent of
            # executable name, UID, or whether code used libc/direct syscall.
            if arch == "aarch64":
                syscalls = ("openat,openat2," if field=="dir" else "") + "mkdirat,unlinkat,renameat,renameat2,fchmod,fchmodat,fchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr,truncate,ftruncate,linkat,symlinkat,mknodat,utimensat"
                rules.append(f'-a always,exit -F arch={arch} -S {syscalls} -F {field}={item["path"]} -k guard_tree')
            else:
                rules.append(f'-a always,exit -F arch={arch} -F {field}={item["path"]} -F perm=wa -k guard_tree')
        for executable in c["audit_exec"]:
            rules.append(f'-a always,exit -F arch={arch} -F path={executable} -F perm=x -k guard_exec')
    service = f"""[Unit]
Description=Protected metadata watchdog
After=auditd.service network-online.target
Wants=network-online.target
[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 -I {library}/watch.py run /etc/agent-guard/policy.json
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/agent-guard
ProtectHome=read-only
PrivateTmp=yes
RestrictSUIDSGID=yes
[Install]
WantedBy=multi-user.target
"""
    outputs = {"sshd-global.conf":"PermitUserEnvironment no\n", "sshd-match.conf":ssh, "sudoers":sudo,
               "70-agent-guard.rules":"\n".join(rules)+"\n", "agent-guard-watch.service":service,
               "policy.json":json.dumps(c,ensure_ascii=False,indent=2)+"\n"}
    # Separate small Python launchers retain mode identity; -I ignores PYTHONPATH,
    # user site packages, and the caller's current directory.
    for name in ["guard-shell", "guard-ssh", "safe-docker", *["guard-"+tool for tool in c["tools"]]]:
        outputs[name] = f'#!/usr/bin/python3 -I\nimport runpy\nimport sys\nns = runpy.run_path({(library+"/guard.py")!r})\nsys.argv[0] = {name!r}\nsys.exit(ns["main"]())\n'
    return outputs

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("policy")
    p.add_argument("output")
    a=p.parse_args()
    c=json.loads(Path(a.policy).read_text())
    out=Path(a.output)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, data in render(c).items():
        (out/name).write_text(data)
    print("Rendered review candidate only; no host configuration changed.")
