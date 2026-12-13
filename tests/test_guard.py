import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def module(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
g=module("guard"); r=module("render"); w=module("watch")

class Contracts(unittest.TestCase):
    def setUp(self):
        self.c=json.loads((ROOT/"example.json").read_text())
    def ok(self,tool,argv): return g.validate(argv,self.c,tool)
    def no(self,tool,argv):
        with self.assertRaises(g.Denied): self.ok(tool,argv)
    def test_lark_metadata(self):
        for argv in [
          ["drive","+create-folder","--folder-token","parent","--name","example-123-S01","--as","user"],
          ["drive","files","list","--folder-token","parent","--as","user","--page-size","200"],
          ["drive","+search","--query","example","--as","user"],
          ["drive","+permission-get-setting","--token","abc","--type","folder","--as","user"]]:
            self.ok("lark",argv)
    def test_lark_escape(self):
        for argv in [["drive","+delete"],["drive","files","list","--as","user"],
                     ["drive","files","list","--folder-token","x","--as","user","--page-size","201"],
                     ["drive","+search","--query","x","--query","y","--as","user"],
                     ["drive","+search","--query","x","--as","root"],
                     ["drive","+search","--query=x","--as","user"],
                     ["drive","+search","--query","--help","--as","user"],
                     ["drive","+search","--query","x\ny","--as","user"]]: self.no("lark",argv)
    def test_opencli_observed(self):
        for argv in [["chatgpt","status"],["chatgpt","read","-f","md"],
                     ["chatgpt","new","--window","foreground"],
                     ["chatgpt","detail","abc-123"],
                     ["chatgpt","ask","literal $(id); `id`","--timeout","120"]]: self.ok("opencli",argv)
    def test_opencli_unknown_and_file_exfil(self):
        for argv in [["claude","status"],["chatgpt","login"],["chatgpt","model","x"],
                     ["chatgpt","ask","x","--trace","on"],
                     ["chatgpt","image","x"],
                     ["chatgpt","status","--format","json","--format","md"]]: self.no("opencli",argv)
    def test_input_snapshot_not_privileged_path_lookup(self):
        import base64
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); original=root/'input.png'; original.write_bytes(b'original')
            packed=g.pack_input('input',str(original),[100])
            original.unlink(); original.symlink_to('/etc/passwd')
            staged=g.stage_input('input',packed,root/'stage',[100])
            self.assertEqual(Path(staged).read_bytes(),b'original')
            with self.assertRaises(OSError): g.pack_input('input',str(original),[100])
            with self.assertRaises(g.Denied):
                g.stage_input('input',[{'name':'../escape','data':base64.b64encode(b'x').decode()}],root/'bad',[100])
    def test_output_cannot_overwrite_existing_symlink(self):
        import base64
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); secret=root/'secret'; secret.write_text('secret')
            dest=root/'out'; dest.symlink_to(secret)
            with self.assertRaises(FileExistsError):
                g.unpack_outputs([{'kind':'output','destination':str(dest),'files':[{'name':'result','data':base64.b64encode(b'changed').decode()}]}])
            self.assertEqual(secret.read_text(),'secret')
    def test_attachment_size_and_file_count(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x';p.write_bytes(b'ab')
            with self.assertRaises(g.Denied):g.pack_input('input',str(p),[1])
    def test_feishu_option_order(self):
        self.assertEqual(self.ok('feishu',['--dry-run','tok','/some/path']),['--dry-run','tok','/some/path'])
    def test_staged_contract_rewrites_every_file_path(self):
        calls=[]
        def stage(kind,value): calls.append((kind,value));return '/private/job/input'
        argv=g.validate(['chatgpt','ask-file','x','--file','/etc/passwd'],self.c,'opencli',stage)
        self.assertNotIn('/etc/passwd',argv)
        self.assertEqual(calls,[('input','/etc/passwd')])
    def test_render_group_rules_and_forwarding(self):
        files=r.render(self.c)
        self.assertEqual(files["sudoers"].count("NOPASSWD"),4)
        self.assertNotIn(" *",files["sudoers"])
        self.assertIn("AllowAgentForwarding yes",files["sshd-match.conf"])
        self.assertNotIn("DisableForwarding",files["sshd-match.conf"])
        self.assertIn("Match Group restricted_agents",files["sshd-match.conf"])
        self.assertNotIn("auid>=",files["70-agent-guard.rules"])
    def test_config_injection(self):
        for key,value in [("restricted_group","x\nMatch all"),("bin_dir","/tmp/x y"),("trusted_group","restricted_agents")]:
            c=copy.deepcopy(self.c); c[key]=value
            with self.assertRaises(ValueError): r.render(c)
    def test_sudo_identity_not_environment_alone(self):
        with patch.dict(os.environ,{"SUDO_USER":"root","SUDO_UID":"0"}):
            with self.assertRaises(g.Denied): g.identity(self.c)
    def test_no_shell_dispatch(self):
        self.c['run_as']='nobody'
        with patch.object(g,'member',side_effect=lambda u,x:x==self.c['restricted_group']):
            for cmd in ['', 'sftp', 'scp -t /tmp/x', 'rsync --server .', 'bash -c id','lark drive +search --query x --as user; id']:
                with patch.dict(os.environ,{'SSH_ORIGINAL_COMMAND':cmd}):
                    with self.assertRaises(g.Denied): g.gateway(self.c)
    def test_metadata_watch(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a'; p.write_text('x')
            items=[{'path':d,'kind':'dir'}]
            a=w.snapshot(items,20); p.chmod(0o600); b=w.snapshot(items,20)
            self.assertIn(str(p),w.difference(a,b,True))
            q=Path(d)/'link'; q.symlink_to('/etc')
            snap=w.snapshot(items,20)
            self.assertIn(str(q),snap)
            self.assertNotIn(str(q/'passwd'),snap)
            with self.assertRaises(ValueError): w.snapshot(items,1)
    def test_alert_failure_persists_and_retries(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'watched'; p.mkdir(); f=p/'a'; f.write_text('a')
            c=copy.deepcopy(self.c); c['protected']=[{'path':str(p),'kind':'dir'}]
            c['watch'].update(baseline=d+'/base',state=d+'/state')
            w.atomic(c['watch']['baseline'],w.snapshot(c['protected'],100))
            f.chmod(0o600)
            with patch.object(w,'send',return_value=False): w.run(c,True)
            self.assertIsNotNone(json.loads(Path(d+'/state').read_text())['pending'])
            with patch.object(w,'send',return_value=True) as send: w.run(c,True)
            self.assertEqual(send.call_count,1)
            self.assertIsNone(json.loads(Path(d+'/state').read_text())['pending'])
    def test_watch_baseline_never_automatically_changes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'p'; p.mkdir(); f=p/'a'; f.write_text('a')
            c=copy.deepcopy(self.c); c['protected']=[{'path':str(p),'kind':'dir'}]
            c['watch'].update(baseline=d+'/base',state=d+'/state')
            w.atomic(d+'/base',w.snapshot(c['protected'],100)); original=Path(d+'/base').read_bytes()
            f.chmod(0o600)
            with patch.object(w,'send',return_value=True): w.run(c,True)
            self.assertEqual(Path(d+'/base').read_bytes(),original)

class ProcessIntegration(unittest.TestCase):
    def test_download_roundtrip_and_environment(self):
        import contextlib, io, pwd, base64
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);jobs=root/'jobs';jobs.mkdir(mode=0o700)
            executable=root/'fake-cli'
            executable.write_text("#!/usr/bin/python3\nimport os,sys\nfrom pathlib import Path\nassert 'PYTHONPATH' not in os.environ\nassert os.environ['HOME']\nPath(sys.argv[sys.argv.index('--output')+1]).write_bytes(b'downloaded')\nprint('tool completed')\n")
            executable.chmod(0o700)
            c=json.loads((ROOT/'example.json').read_text())
            c['run_as']=pwd.getpwuid(os.getuid()).pw_name;c['staging_dir']=str(jobs)
            c['tools']['lark']['executable']=str(executable)
            request={'argv':['drive','+download','--file-token','abc','--output','/ignored/caller/label','--overwrite','--as','user'],'inputs':{}}
            output=io.StringIO()
            with patch.object(g,'identity',return_value='fixture'),patch.object(g,'trusted_path',side_effect=lambda p,*a,**kw:p),patch.object(g.sys,'stdin',io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))),contextlib.redirect_stdout(output):
                self.assertEqual(g.broker(c,'lark'),0)
            response=json.loads(output.getvalue())
            self.assertEqual(response['returncode'],0)
            self.assertEqual(base64.b64decode(response['outputs'][0]['files'][0]['data']),b'downloaded')
            self.assertEqual(list(jobs.iterdir()),[])
    def test_input_label_cannot_read_host_file(self):
        import contextlib,io,pwd
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);jobs=root/'jobs';jobs.mkdir(mode=0o700)
            executable=root/'fake-cli';executable.write_text('#!/bin/sh\nexit 0\n');executable.chmod(0o700)
            c=json.loads((ROOT/'example.json').read_text());c['run_as']=pwd.getpwuid(os.getuid()).pw_name;c['staging_dir']=str(jobs);c['tools']['opencli']['executable']=str(executable)
            request={'argv':['chatgpt','ask-file','x','--file','/etc/passwd'],'inputs':{}}
            with patch.object(g,'identity',return_value='fixture'),patch.object(g,'trusted_path',side_effect=lambda p,*a,**kw:p),patch.object(g.sys,'stdin',io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))),patch.object(g,'execute') as execute:
                with self.assertRaises(g.Denied):g.broker(c,'opencli')
                execute.assert_not_called()
            self.assertEqual(list(jobs.iterdir()),[])
    def test_tool_timeout_ends_process(self):
        import sys
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(g.Denied):g.execute(sys.executable,['-c','import time;time.sleep(30)'],{'PATH':'/usr/bin:/bin'},d,0.1)
    def test_fixed_shell_never_evaluates_command(self):
        c=json.loads((ROOT/'example.json').read_text())
        with patch.object(g,'load_policy',return_value=c),patch.object(g.sys,'argv',['guard-shell','-c','id']),patch.object(g,'gateway') as gateway:
            self.assertEqual(g.main(),126);gateway.assert_not_called()
        with patch.object(g,'load_policy',return_value=c),patch.object(g.sys,'argv',['guard-shell','-c','/usr/local/bin/guard-ssh']),patch.object(g,'gateway',return_value=0):
            self.assertEqual(g.main(),0)
    def test_rootful_docker_rejected(self):
        with patch.object(g.os,'getuid',return_value=0),patch.object(g.sys,'argv',['safe-docker','run','--privileged','image']),patch.object(g,'safe_docker') as docker:
            self.assertEqual(g.main(),126);docker.assert_not_called()
    def test_rootless_disabled(self):
        c=json.loads((ROOT/'example.json').read_text())
        with patch.object(g.os,'getuid',return_value=1000),patch.object(g.pwd,'getpwuid',return_value=type('P',(),{'pw_name':'fixture'})()),patch.object(g,'member',side_effect=[True,False]):
            with self.assertRaises(g.Denied):g.safe_docker(c,['ps'])

if __name__=='__main__':unittest.main()

class DriftSignature(unittest.TestCase):
    def test_same_drift_same_signature(self):
        base={"/a":[1,420,0,0,111]}
        cur={"/a":[1,384,0,0,222]}
        d=w.difference(base,cur,True)
        self.assertEqual(w.drift_signature(base,cur,d),w.drift_signature(base,cur,d))
    def test_changed_drift_new_signature(self):
        base={"/a":[1,420,0,0,111]}
        cur1={"/a":[1,384,0,0,222]}
        cur2={"/a":[1,384,0,0,222],"/b":[1,420,0,0,333]}
        s1=w.drift_signature(base,cur1,w.difference(base,cur1,True))
        s2=w.drift_signature(base,cur2,w.difference(base,cur2,True))
        self.assertNotEqual(s1,s2)
    def test_ctime_only_not_drift(self):
        base={"/a":[1,420,0,0,111]}
        cur={"/a":[1,420,0,0,999]}
        self.assertEqual(w.difference(base,cur,True),set())
