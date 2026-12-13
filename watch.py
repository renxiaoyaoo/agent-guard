#!/usr/bin/python3 -I
"""Metadata-only detector. Baseline is explicit; never learns changes as safe."""
import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


def snapshot(items, limit):
    result = {}
    def record(name,s):
        result[name]=[stat.S_IFMT(s.st_mode),stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,s.st_ctime_ns]
        if len(result)>limit: raise ValueError("scan entry limit exceeded")
    for item in items:
        path=Path(item["path"])
        st=path.lstat();record(str(path),st)
        if stat.S_ISDIR(st.st_mode):
            def fail(error): raise error
            for root,dirs,files,fd in os.fwalk(path,follow_symlinks=False,onerror=fail):
                record(str(root),os.fstat(fd))
                for name in dirs+files:
                    record(str(Path(root)/name),os.stat(name,dir_fd=fd,follow_symlinks=False))

    return result


def difference(old, new, metadata_only=False):
    keys = old.keys() | new.keys()
    return {k for k in keys if (old.get(k, [])[:4] if metadata_only else old.get(k)) !=
            (new.get(k, [])[:4] if metadata_only else new.get(k))}


def atomic(path, data):
    parent=Path(path).parent
    fd, name = tempfile.mkstemp(prefix=".guard-", dir=parent)
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(data,f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,path)
        d=os.open(parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.exists(name): os.unlink(name)


def drift_signature(baseline, current, drift):
    items=[[k,(baseline.get(k) or [])[:4],(current.get(k) or [])[:4]] for k in sorted(drift)]
    return hashlib.sha256(json.dumps(items).encode()).hexdigest()


def send(w, payload):
    # Generic transport contract: argv from root-owned config, JSON on stdin.
    # No shell; transport failures are retained in state and journal.
    try:
        r=subprocess.run(w["alert_command"], input=json.dumps(payload).encode(),
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                         env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},timeout=20)
        return r.returncode == 0
    except (OSError,subprocess.TimeoutExpired):
        return False


def run(c, once=False):
    w=c["watch"]
    baseline=json.loads(Path(w["baseline"]).read_text())
    previous=baseline
    rolling=deque()
    last_send=0
    while True:
        now=time.time()
        payload={"type":"protected-tree", "time":int(now)}
        try:
            current=snapshot(c["protected"],w["max_entries"])
            changed=difference(previous,current)
            rolling.append((now,changed))
            while rolling and rolling[0][0]<now-w["window"]: rolling.popleft()
            unique=set().union(*(x[1] for x in rolling))
            drift=difference(baseline,current,True)
            payload.update(drift=len(drift),burst=len(unique))
            signature=drift_signature(baseline,current,drift) if drift else None
            burst_alarm=len(unique)>=w["threshold"]
            alarm=bool(drift) or burst_alarm
            previous=current
        except (OSError,ValueError):
            alarm=True; burst_alarm=True; signature=None
            payload["type"]="watch-scan-failure"
        state_path=Path(w["state"])
        saved=json.loads(state_path.read_text()) if state_path.exists() else {}
        pending=saved.get("pending")
        # Dedup: an unchanged drift set alerts once; it re-alerts only when
        # the set changes, on a burst/scan failure, or after the reminder
        # interval (default 24h) so a standing drift is not forgotten.
        reminder=w.get("reminder_secs",86400)
        same=saved.get("signature")==signature and signature is not None
        fresh=not same or burst_alarm or now-saved.get("alerted_at",0)>=reminder
        due=now-last_send>=min(300,w["window"])
        if ((alarm and fresh) or pending) and due:
            to_send=pending or payload
            delivered=send(w,to_send)
            print(json.dumps({**to_send,"delivered":delivered}),flush=True)
            atomic(state_path,{"pending": None if delivered else to_send,
                               "last_attempt":int(now),"delivered":delivered,
                               "signature":signature if delivered else saved.get("signature"),
                               "alerted_at":int(now) if delivered else saved.get("alerted_at",0)})
            last_send=now
        if once: return
        time.sleep(w["interval"])

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=["baseline","once","run"])
    p.add_argument("policy")
    a=p.parse_args()
    # import from this explicitly installed trusted sibling, even under -I
    import runpy
    ns=runpy.run_path(str(Path(__file__).with_name("guard.py")))
    c=ns["load_policy"](a.policy)
    ns["trusted_path"](str(Path(c["watch"]["state"]).parent))
    for path in [c["watch"]["state"],c["watch"]["baseline"]]:
        if Path(path).exists(): ns["trusted_path"](path)
    ns["trusted_path"](c["watch"]["alert_command"][0])
    if a.mode=="baseline":
        if Path(c["watch"]["baseline"]).exists():
            sys.exit("baseline already exists; explicit administrator review required")
        atomic(c["watch"]["baseline"],snapshot(c["protected"],c["watch"]["max_entries"]))
    else:
        run(c,a.mode=="once")
