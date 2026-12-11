#!/usr/bin/python3 -I
"""Review candidate: fixed-schema command broker; no rootful Docker passthrough."""
import base64
import hashlib
import signal
import tempfile
import io
import grp
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import sys
import syslog

CONFIG = "/etc/agent-guard/policy.json"

class Denied(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise Denied(message)

def trusted_path(value, owners=(0,), exists=True):
    """No links, ACLs, or non-owner write on any component. Trusted owners only.

    This intentionally rejects agent-writable input/output trees. Resolving a
    pathname alone is NOT a safe broker for an elevated file-consuming tool.
    """
    p = Path(value)
    require(p.is_absolute() and ".." not in p.parts, "absolute canonical path required")
    for part in [*reversed(p.parents), p]:
        try:
            s = part.lstat()
        except FileNotFoundError:
            require(part == p and not exists, "missing path")
            continue
        require(not stat.S_ISLNK(s.st_mode), "symlink rejected")
        require(s.st_uid in owners and not s.st_mode & 0o022, "untrusted owner/write permission")
        attrs = os.listxattr(part, follow_symlinks=False)
        require(not any(a in attrs for a in ("system.posix_acl_access", "system.posix_acl_default")), "ACL requires review")
    return str(p)

def load_policy(path=CONFIG):
    trusted_path(path)
    with open(path, encoding="utf8") as f:
        c = json.load(f)
    require(c.get("version") == 1, "unknown policy version")
    return c

def member(user, group):
    p, g = pwd.getpwnam(user), grp.getgrnam(group)
    return p.pw_gid == g.gr_gid or user in g.gr_mem

def identity(c):
    user = os.environ.get("SUDO_USER", "")
    require(user and user != "root", "sudo caller required")
    p = pwd.getpwnam(user)
    require(str(p.pw_uid) == os.environ.get("SUDO_UID"), "caller mismatch")
    require(os.getuid() == pwd.getpwnam(c["run_as"]).pw_uid, "wrong run-as user")
    require(member(user, c["restricted_group"]), "restricted group required")
    require(not member(user, c["trusted_group"]), "overlapping groups rejected")
    return user

def typed(value, spec, c, file_handler=None):
    require(isinstance(value, str) and 0 < len(value) <= spec.get("max", 8192), "invalid value length")
    require(not any(ord(ch) < 32 or ord(ch) == 127 for ch in value), "control character rejected")
    require(not value.startswith("-"), "option-like value rejected")
    kind = spec["type"]
    if kind == "enum":
        require(value in spec["values"], "value outside enumeration")
    elif kind == "token":
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value), "invalid token")
    elif kind == "integer":
        require(value.isascii() and value.isdigit() and spec["min"] <= int(value) <= spec["max_value"], "integer out of range")
    elif kind in ("input", "output", "directory", "output_directory"):
        # Paths here are caller-side labels, never opened by the elevated tool.
        # The gateway snapshots bytes as the caller; the broker rewrites every
        # file operand into a fresh private staging directory.
        require(len(value) <= 4096 and "," not in value, "single path required")
        if file_handler is not None:
            return file_handler(kind, value)
    elif kind != "text":
        raise Denied("unknown value type")
    return value

def validate(argv, c, tool, file_handler=None):
    require(isinstance(argv, list) and len(argv) <= 64 and all(isinstance(x, str) for x in argv), "invalid argv")
    forms = c["tools"][tool]["forms"]
    for form in sorted(forms, key=lambda x: -len(x["prefix"])):
        prefix = form["prefix"]
        if argv[:len(prefix)] != prefix:
            continue
        rest, positional, options = argv[len(prefix):], [], {}
        i = 0
        while i < len(rest):
            a = rest[i]
            if a.startswith("-"):
                require(a in form.get("options", {}), "unknown option")
                require(a not in options, "duplicate option")
                s = form["options"][a]
                if s["type"] == "flag":
                    options[a] = None
                else:
                    i += 1
                    require(i < len(rest), "missing option value")
                    options[a] = typed(rest[i], s, c, file_handler)
            else:
                positional.append(a)
            i += 1
        specs = form.get("positional", [])
        require(len(positional) == len(specs), "wrong positional argument count")
        positional = [typed(v, s, c, file_handler) for v, s in zip(positional, specs)]
        require(set(form.get("required", [])).issubset(options), "required option missing")
        for choices in form.get("exactly_one", []):
            require(sum(x in options for x in choices) == 1, "exactly one option required")
        result = list(prefix)
        if not c["tools"][tool].get("options_first",False):
            result += positional
        for key in sorted(options):
            result.append(key)
            if options[key] is not None:
                result.append(options[key])
        if c["tools"][tool].get("options_first",False):
            result += positional
        return result
    raise Denied("command not in contract")

def event(kind, user, tool, result):
    # Never log prompts, tokens, paths, CLI output, or inherited env values.
    syslog.openlog("agent-guard", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
    syslog.syslog(syslog.LOG_NOTICE, json.dumps(dict(kind=kind, caller=user, tool=tool, result=result)))

MAX_BYTES = 32 * 1024 * 1024
MAX_REQUEST = 48 * 1024 * 1024


def read_regular(path, remaining):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode), "regular file required")
        require(st.st_size <= remaining, "attachment too large")
        data = f.read(remaining + 1)
        require(len(data) <= remaining, "attachment grew too large")
        return data


def pack_input(kind, value, budget):
    # Called BEFORE sudo under the authenticated restricted UID. Following a
    # parent symlink cannot increase that UID's read authority.
    if kind == "directory":
        root=Path(value)
        names=sorted(p.name for p in root.iterdir() if not p.is_dir())
        require(0 < len(names) <= 64, "directory size invalid")
        paths=[root/n for n in names]
    else:
        paths=[Path(value)]
    files=[]
    for path in paths:
        require(re.fullmatch(r"[^/\x00-\x1f]{1,240}",path.name) and path.name not in (".",".."), "bad attachment name")
        data=read_regular(path,budget[0]); budget[0]-=len(data)
        files.append({"name":path.name,"data":base64.b64encode(data).decode("ascii")})
    return files


def stage_input(kind, files, dest, budget):
    require(isinstance(files,list) and 0 < len(files) <= (64 if kind=="directory" else 1), "bad attachment list")
    dest.mkdir(mode=0o700)
    seen=set()
    for item in files:
        require(isinstance(item,dict) and set(item)=={"name","data"}, "bad attachment")
        name=item["name"]
        require(isinstance(name,str) and re.fullmatch(r"[^/\x00-\x1f]{1,240}",name) and name not in (".",".."), "bad attachment name")
        require(name not in seen, "duplicate attachment")
        seen.add(name)
        require(isinstance(item["data"],str), "bad attachment encoding")
        data=base64.b64decode(item["data"],validate=True)
        require(len(data)<=budget[0], "attachment budget exceeded")
        budget[0]-=len(data)
        with (dest/name).open("xb") as f: f.write(data)
    return str(dest if kind=="directory" else dest/files[0]["name"])


def execute(executable, argv, env, job, timeout):
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process=subprocess.Popen([executable,*argv],cwd=job,env=env,
                                 stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                                 start_new_session=True)
        try:
            rc=process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid,signal.SIGKILL); process.wait()
            raise Denied("tool timed out")
        finally:
            # A tool must not leave credential-bearing background children alive.
            try: os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError: pass
        output=[]
        for f in (stdout,stderr):
            require(f.tell() <= 4*1024*1024, "tool output too large")
            f.seek(0); output.append(f.read().decode("utf8",errors="replace"))
    return rc,output


def broker(c, tool):
    user = identity(c)
    require(tool in c["tools"], "unknown broker")
    raw = sys.stdin.buffer.read(MAX_REQUEST+1)
    require(len(raw) <= MAX_REQUEST, "request too large")
    try:
        request=json.loads(raw)
        require(isinstance(request,dict) and set(request)=={"argv","inputs"}, "invalid request")
        require(isinstance(request["inputs"],dict), "invalid inputs")
        config = c["tools"][tool]
        owners = (0, pwd.getpwnam(c["run_as"]).pw_uid)
        executable = trusted_path(config["executable"], owners)
        require(Path(executable).is_file(), "executable is not a file")
        staging=trusted_path(c["staging_dir"],owners)
        st=Path(staging).stat()
        require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,"private staging directory required")
        env = {"HOME": pwd.getpwnam(c["run_as"]).pw_dir,
               "USER": c["run_as"], "LOGNAME": c["run_as"],
               "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        for directory in config.get("path", []): trusted_path(directory,owners)
        env["PATH"] = ":".join(config.get("path", []) + ["/usr/bin", "/bin"])
        with tempfile.TemporaryDirectory(prefix="job-",dir=staging) as work:
            job=Path(work); budget=[MAX_BYTES]; outputs=[]; consumed=set(); counter=[0]
            def stage(kind,value):
                counter[0]+=1
                dest=job/str(counter[0])
                if kind in ("input","directory"):
                    require(value in request["inputs"],"attachment missing")
                    consumed.add(value)
                    return stage_input(kind,request["inputs"][value],dest,budget)
                dest.mkdir(mode=0o700)
                path=dest/"result" if kind=="output" else dest
                outputs.append((kind,value,path))
                return str(path)
            argv=validate(request["argv"],c,tool,stage)
            require(consumed==set(request["inputs"]),"unused attachment")
            event("request", user, tool, "accepted")
            rc, streams=execute(executable,argv,env,work,config.get("timeout",360))
            returned=[]; budget=[MAX_BYTES]
            if rc==0:
                for kind,value,path in outputs:
                    paths=[path] if kind=="output" else sorted(path.iterdir())
                    require(len(paths)<=64,"too many output files")
                    files=[]
                    for f in paths:
                        data=read_regular(f,budget[0]); budget[0]-=len(data)
                        files.append({"name":f.name,"data":base64.b64encode(data).decode("ascii")})
                    returned.append({"kind":kind,"destination":value,"files":files})
            event("completion", user, tool, rc)
            print(json.dumps({"returncode":rc,"stdout":streams[0],"stderr":streams[1],"outputs":returned}))
            return 0 # transport status; actual tool status is in the envelope
    except Exception:
        event("request", user, tool, "denied-or-failed")
        raise


def unpack_outputs(outputs):
    # Always runs as the restricted caller. Even a hostile destination cannot
    # write anything that this UID could not already write.
    for item in outputs:
        dest=Path(item["destination"])
        if item["kind"]=="output_directory": dest.mkdir(parents=True,exist_ok=True)
        for f in item["files"]:
            require(Path(f["name"]).name==f["name"] and f["name"] not in (".",".."), "bad output name")
            path=dest if item["kind"]=="output" else dest/f["name"]
            data=base64.b64decode(f["data"],validate=True)
            # O_EXCL avoids symlink/hardlink overwrite; existing output must be
            # moved aside by its owner before retrying.
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as stream: stream.write(data)


def gateway(c):
    user = pwd.getpwuid(os.getuid()).pw_name
    require(member(user, c["restricted_group"]), "restricted group required")
    require(not member(user, c["trusted_group"]), "overlapping groups rejected")
    original = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    require(0 < len(original) <= 32768, "command required")
    args = shlex.split(original, posix=True)
    if args and args[0]=="deliver":
        return deliver(c,args[1:])
    require(args and args[0] in c["tools"], "shell/subsystem/transfer command denied")
    tool, argv = args[0], args[1:]
    argv = validate(argv, c, tool)
    inputs={}; budget=[MAX_BYTES]
    def collect(kind,value):
        if kind in ("input","directory") and value not in inputs:
            inputs[value]=pack_input(kind,value,budget)
        return value
    validate(argv,c,tool,collect)
    wrapper = c["bin_dir"] + "/guard-" + tool
    result=subprocess.run(["/usr/bin/sudo", "-n", "-u", c["run_as"], "--", wrapper],
                          input=json.dumps({"argv":argv,"inputs":inputs}).encode(),cwd="/",
                          stdout=subprocess.PIPE,env={"PATH":"/usr/bin:/bin", "LANG":"C.UTF-8"})
    if result.returncode: return result.returncode
    response=json.loads(result.stdout)
    unpack_outputs(response["outputs"])
    sys.stdout.write(response["stdout"]);sys.stderr.write(response["stderr"])
    return response["returncode"]


def deliver(c,args):
    require(len(args)==1 and re.fullmatch(r"[A-Za-z0-9_-]{1,96}",args[0]),"one order ID required")
    d=c["delivery"]
    user=pwd.getpwuid(os.getuid()).pw_name
    root=Path(d["source_root"])
    for part in d["source_layout"]:
        value=part.format(user=user,order=args[0])
        require(Path(value).name==value and value not in (".",".."),"invalid source layout")
        root=root/value
    names=sorted(p.name for p in root.iterdir() if re.fullmatch(r"[0-9]{2}_[^/]+[.]png",p.name))
    require(len(names)==12 and {n[:2] for n in names}=={f"{i:02}" for i in range(1,13)},"12 numbered PNGs required")
    names+=d["extra_files"]
    require(len(names)==14 and len(set(names))==14,"14 distinct files required")
    for name in names: require(Path(name).name==name and not any(ord(x)<32 for x in name),"invalid filename")
    host=d["host"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+",host) and not host.startswith("-"),"invalid host alias")
    trusted_path(d["ssh_config"])
    remote=d["destination_root"].rstrip("/")+"/"+args[0]
    require(remote.startswith("/") and "\n" not in remote,"invalid destination")
    env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"}
    sock=os.environ.get("SSH_AUTH_SOCK")
    require(sock and stat.S_ISSOCK(os.stat(sock).st_mode) and os.stat(sock).st_uid==os.getuid(),"forwarded agent required")
    env["SSH_AUTH_SOCK"]=sock
    common=["-F",d["ssh_config"],"-o","BatchMode=yes","-o","ControlMaster=no","-o","ControlPath=none","-o","ControlPersist=no","-o","StrictHostKeyChecking=yes"]
    with tempfile.TemporaryDirectory(prefix="guard-deliver-") as temp:
        # Snapshot as caller once; upload and hash the same bytes.
        budget=[MAX_BYTES]; hashes={}
        for name in names:
            data=read_regular(root/name,budget[0]);budget[0]-=len(data)
            (Path(temp)/name).write_bytes(data)
            hashes[name]=hashlib.md5(data).hexdigest()
        subprocess.run(["/usr/bin/ssh",*common,host,"mkdir -p -- "+shlex.quote(remote)],env=env,check=True,timeout=30)
        # OpenSSH >=9 uses SFTP for outbound scp. Never enable legacy -O mode.
        subprocess.run(["/usr/bin/scp",*common,*[str(Path(temp)/n) for n in names],host+":"+remote+"/"],env=env,check=True,timeout=300)
        for name in names:
            result=subprocess.run(["/usr/bin/ssh",*common,host,"md5 -q "+shlex.quote(remote+"/"+name)],env=env,check=True,timeout=30,stdout=subprocess.PIPE)
            require(result.stdout.decode().strip()==hashes[name],"remote digest mismatch")
    print("VERIFY 14/14 OK")
    return 0


def safe_docker(c,args):
    require(os.getuid()!=0,"rootful Docker is disabled")
    user=pwd.getpwuid(os.getuid()).pw_name
    require(member(user,c["trusted_group"]) and not member(user,c["restricted_group"]),"trusted group required")
    config=c.get("rootless",{})
    require(config.get("enabled") is True,"rootless backend not provisioned")
    runtime=Path("/run/user")/str(os.getuid())
    trusted_path(str(runtime),(0,os.getuid()))
    require(runtime.stat().st_uid==os.getuid() and stat.S_IMODE(runtime.stat().st_mode)==0o700,"private runtime required")
    sock=runtime/"docker.sock"; st=sock.lstat()
    require(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.getuid(),"own rootless socket required")
    executable=trusted_path(config["docker"])
    require(not any(x.startswith(("-H","--host","--context","--config")) for x in args),"daemon override forbidden")
    env={"PATH":"/usr/bin:/bin","HOME":pwd.getpwuid(os.getuid()).pw_dir,"LANG":"C.UTF-8",
         "XDG_RUNTIME_DIR":str(runtime)}
    endpoint="unix://"+str(sock)
    result=subprocess.run([executable,"--host",endpoint,"info","--format","{{json .SecurityOptions}}"],
                          env=env,cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=15,check=True)
    options=json.loads(result.stdout)
    require("name=rootless" in options,"daemon is not rootless")
    event("docker",user,"rootless","accepted")
    return subprocess.run([executable,"--host",endpoint,*args],env=env,cwd=os.getcwd()).returncode


def main():
    try:
        mode = Path(sys.argv[0]).name
        if mode == "safe-docker":
            if os.getuid()==0:
                event("docker",os.environ.get("SUDO_USER","unknown"),"docker","rootful-denied")
                raise Denied("rootful Docker passthrough is disabled")
            return safe_docker(load_policy(),sys.argv[1:])
        c = load_policy()
        if mode == "guard-shell":
            require(sys.argv[1:]==["-c",c["bin_dir"]+"/guard-ssh"],"fixed SSH invocation required")
            return gateway(c)
        require(len(sys.argv) == 1, "no command-line arguments accepted")
        if mode == "guard-ssh":
            return gateway(c)
        return broker(c, mode.removeprefix("guard-"))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("agent-guard: denied or failed; administrator review required", file=sys.stderr)
        return 126

if __name__ == "__main__":
    sys.exit(main())
