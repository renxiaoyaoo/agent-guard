#!/usr/bin/python3 -I
"""One transport; secret in root-only file, never in argv or failure output."""
import json
import os
from pathlib import Path
import re
import runpy
import sys
import urllib.request


def main():
    ns=runpy.run_path(str(Path(__file__).with_name("guard.py")))
    secret="/etc/agent-guard/telegram.json"
    ns["trusted_path"](secret)
    s=Path(secret).stat()
    if s.st_mode & 0o077:
        raise ValueError("private credential permissions required")
    c=json.loads(Path(secret).read_text())
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+",c["bot_token"]):
        raise ValueError("bad bot token")
    raw=sys.stdin.buffer.read(8193)
    if len(raw)>8192: raise ValueError("alert too long")
    payload=json.loads(raw)
    # Fixed service endpoint; redirects refused to avoid credential forwarding.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    body=json.dumps({"chat_id":c["chat_id"],"text":"Agent guard: "+json.dumps(payload)}).encode()
    base=c.get("server_url","https://api.telegram.org")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+",base): raise ValueError("bad server url")
    req=urllib.request.Request(base+"/bot"+c["bot_token"]+"/sendMessage",
                               data=body,headers={"Content-Type":"application/json","User-Agent":"agent-guard/1.0"})
    with opener.open(req,timeout=15) as r:
        result=json.load(r)
    if result.get("ok") is not True: raise ValueError("delivery rejected")

if __name__=="__main__":
    try: main()
    except Exception:
        print("telegram delivery failed",file=sys.stderr)
        sys.exit(1)
