#!/usr/bin/python3 -I
"""Disposable GitHub-hosted Linux integration only; NEVER run on a real host.

Creates unique fixture accounts and a loopback-only sshd. Tests the real
sshd -> fixed shell -> gateway -> sudo -> broker -> process -> caller chain.
"""
import json
import os
from pathlib import Path
import pwd
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

if os.geteuid()!=0 or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
    sys.exit('REFUSED: disposable GitHub-hosted runner with explicit preserved environment required')

SOURCE=Path(__file__).resolve().parents[1]
render=runpy.run_path(str(SOURCE/'render.py'))['render']
prefix='ag'+uuid.uuid4().hex[:8]
limited=prefix+'l';second=prefix+'s';owner=prefix+'o';trusted=prefix+'t'
restricted_group=prefix+'r';trusted_group=prefix+'g'
users=[];groups=[];sshd=None;rules=[]
config_dir=Path('/etc/agent-guard')
sudoers=Path('/etc/sudoers.d')/(prefix+'-guard')
if config_dir.exists() or sudoers.exists():sys.exit('REFUSED: existing guard configuration')
root=Path(tempfile.mkdtemp(prefix=prefix+'-',dir='/usr/local'))  # /opt on runners fails sshd StrictModes parent-chain check
root.chmod(0o755)

def run(argv,**kwargs):
    try:
        return subprocess.run(argv,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kwargs)
    except subprocess.CalledProcessError as error:
        # Surface the failing command's own diagnostics (e.g. sshd -t) in CI
        # logs instead of an opaque CalledProcessError with swallowed stderr.
        print('FAILED:',argv,'exit',error.returncode,file=sys.stderr)
        for label,data in [('stdout',error.stdout),('stderr',error.stderr)]:
            if data:print(label+':',data.decode(errors='replace'),file=sys.stderr)
        raise

def write(path,data,mode=0o644):
    path.write_text(data);path.chmod(mode)

try:
    for group in [restricted_group,trusted_group]:
        run(['groupadd',group]);groups.append(group)
    bindir=root/'bin';lib=root/'lib';keys=root/'keys';jobs=root/'jobs';protected=root/'protected'
    for p in [bindir,lib,keys,protected]:p.mkdir(mode=0o755)
    config_dir.mkdir(mode=0o755)
    for name in ['guard.py','watch.py','telegram.py']:shutil.copyfile(SOURCE/name,lib/name)
    # A random fixture username does not need a usable password; public key only.
    for name,group,shell in [(limited,restricted_group,str(bindir/'guard-shell')),
                             (owner,trusted_group,'/bin/sh'),(trusted,trusted_group,'/bin/sh')]:
        run(['useradd','-m','-g',group,'-s',shell,'-p','x',name]);users.append(name)
    owner_uid=pwd.getpwnam(owner).pw_uid
    jobs.mkdir(mode=0o700);os.chown(jobs,owner_uid,pwd.getpwnam(owner).pw_gid)
    cli=lib/'fixture-cli'
    write(cli,"#!/usr/bin/python3\nimport os,sys\nfrom pathlib import Path\nassert 'PYTHONPATH' not in os.environ\nassert 'SSH_AUTH_SOCK' not in os.environ\nsrc=Path(sys.argv[sys.argv.index('--input')+1]);dst=Path(sys.argv[sys.argv.index('--output')+1])\nassert src.parent.parent==Path.cwd()\nassert dst.parent.parent==Path.cwd()\ndst.write_bytes(src.read_bytes())\nprint('fixture copied')\n",0o755)
    c=json.loads((SOURCE/'example.json').read_text())
    c.update(trusted_group=trusted_group,restricted_group=restricted_group,run_as=owner,
             bin_dir=str(bindir),library=str(lib),staging_dir=str(jobs),
             protected=[{'path':str(protected),'kind':'dir'}])
    c['tools']={'copy':{'executable':str(cli),'forms':[{'prefix':['transfer'],'positional':[],
        'options':{'--input':{'type':'input'},'--output':{'type':'output'}},'required':['--input','--output']}]}}
    generated=render(c)
    for name in ['guard-shell','guard-ssh','guard-copy','safe-docker']:write(bindir/name,generated[name],0o755)
    write(config_dir/'policy.json',json.dumps(c))
    write(sudoers,generated['sudoers'],0o440)
    run(['visudo','-c','-f',str(sudoers)])
    run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(root/'hostkey')])
    (root/'hostkey').chmod(0o600)  # runner umask leaves 0644; sshd refuses it
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];sock.close()
    known=root/'known_hosts';write(known,'[127.0.0.1]:'+str(port)+' '+(root/'hostkey.pub').read_text())
    config=root/'sshd_config'
    write(config,f"Port {port}\nListenAddress 127.0.0.1\nHostKey {root}/hostkey\nPidFile {root}/sshd.pid\nAuthorizedKeysFile {keys}/%u\nUsePAM yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\nSubsystem sftp internal-sftp\n"+generated['sshd-global.conf']+generated['sshd-match.conf'])
    Path('/run/sshd').mkdir(mode=0o755,exist_ok=True)
    run(['/usr/sbin/sshd','-t','-f',str(config)])
    sshd=subprocess.Popen(['/usr/sbin/sshd','-D','-f',str(config),'-E',str(root/'sshd.log')])
    for _ in range(50):
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.1):break
        except OSError:time.sleep(.1)
    else:raise AssertionError('fixture sshd did not listen')
    def prepare_user(name):
        run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(root/(name+'-key'))])
        (root/(name+'-key')).chmod(0o600)  # same umask issue; ssh client refuses 0644
        write(keys/name,(root/(name+'-key.pub')).read_text())
        p=pwd.getpwnam(name);input_path=Path(p.pw_dir)/'input';input_path.write_bytes(b'fixture payload')
        os.chown(input_path,p.pw_uid,p.pw_gid);input_path.chmod(0o600)
        allowed=protected/name;allowed.mkdir(mode=0o700);os.chown(allowed,p.pw_uid,p.pw_gid)
        return input_path,allowed
    def ssh(name,command=None,extra=()):
        argv=['ssh','-F','/dev/null','-i',str(root/(name+'-key')),'-p',str(port),
              '-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
              '-o','UserKnownHostsFile='+str(known),'-o','ControlMaster=no',*extra,name+'@127.0.0.1']
        if command is not None:argv.append(command)
        return subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    input_path,allowed=prepare_user(limited)
    for name in [owner,trusted]:prepare_user(name)
    # Add a new account AFTER installation, without changing Match or sudoers.
    run(['useradd','-m','-g',restricted_group,'-s',str(bindir/'guard-shell'),'-p','x',second]);users.append(second)
    second_input,second_allowed=prepare_user(second)
    key=prefix+'_audit'
    # Audit dir watches are not recursive: successful writes land in the
    # per-user allowed subdirectories, so watch those as well as protected.
    for watched in [protected,allowed,second_allowed]:
        rule=['-a','always,exit','-F','arch=b64','-F','dir='+str(watched),'-F','perm=wa','-k',key]
        run(['auditctl',*rule]);rules.append(rule)
    for name,source,destination in [(limited,input_path,allowed),(second,second_input,second_allowed)]:
        result=ssh(name,f'copy transfer --input {source} --output {destination}/copy')
        assert result.returncode==0,(result.returncode,result.stderr.decode())
        assert (destination/'copy').read_bytes()==b'fixture payload'
        result=ssh(name,f'copy transfer --input {source} --output {protected}/denied-{name}')
        assert result.returncode!=0 and not (protected/('denied-'+name)).exists()
        # Repeat output to the existing file: O_EXCL failure inside the
        # watched allowed directory gives an attributable denied-write event.
        result=ssh(name,f'copy transfer --input {source} --output {destination}/copy')
        assert result.returncode!=0 and (destination/'copy').read_bytes()==b'fixture payload'
    # The root secret cannot be read through a file operand.
    secret=root/'secret';write(secret,'protected fixture',0o600)
    result=ssh(limited,f'copy transfer --input {secret} --output {allowed}/secret-copy')
    assert result.returncode!=0 and secret.read_text()=='protected fixture'
    # Even bypassing SSH to call an authorized sudo broker cannot request a path
    # read: the caller must supply bytes, and unused/missing attachments fail.
    request={'argv':['transfer','--input',str(secret),'--output','label'],'inputs':{}}
    result=subprocess.run(['runuser','-u',limited,'--','sudo','-n','-u',owner,'--',str(bindir/'guard-copy')],input=json.dumps(request).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert result.returncode!=0
    # Shell startup files cannot run before ForceCommand with the fixed shell.
    marker=Path(pwd.getpwnam(limited).pw_dir)/'startup-ran'
    bashrc=marker.parent/'.bashrc';write(bashrc,'touch '+str(marker)+'\n');os.chown(bashrc,pwd.getpwnam(limited).pw_uid,pwd.getpwnam(limited).pw_gid)
    for command in [None,'id','scp -t /tmp/x','rsync --server .','copy transfer --input x --output y; id']:
        assert ssh(limited,command).returncode!=0
    assert not marker.exists()
    assert ssh(limited,'sftp',extra=['-s']).returncode!=0
    for name in [owner,trusted]:assert ssh(name,'id -u').returncode==0
    assert ssh(limited,extra=['-N','-o','ExitOnForwardFailure=yes','-R','0:127.0.0.1:1']).returncode!=0
    assert ssh(limited,extra=['-N','-o','ExitOnForwardFailure=yes','-R',str(root/'forward.sock')+':127.0.0.1:1']).returncode!=0
    tty=ssh(limited,'id',extra=['-tt']);assert b'PTY allocation request failed' in tty.stderr
    result=subprocess.run(['runuser','-u',trusted,'--','sudo','-n','--',str(bindir/'safe-docker')],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert result.returncode!=0
    # Audit success and denied writes retain each independent SSH login auid.
    expected=[pwd.getpwnam(x).pw_uid for x in [limited,second]]
    for _ in range(50):
        # Explicit --input: ausearch's default log search finds nothing on
        # the runner even though auditd is recording to this file.
        result=subprocess.run(['ausearch','-k',key,'--input','/var/log/audit/audit.log','--raw'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        lines=result.stdout.splitlines()
        if all(any(f'auid={uid} ' in line and 'success=yes' in line for line in lines) and
               any(f'auid={uid} ' in line and 'success=no' in line for line in lines) for uid in expected):break
        time.sleep(.1)
    else:
        for argv in [['auditctl','-s'],['auditctl','-l'],['ausearch','-k',key,'--raw'],
                     ['ls','-l','/var/log/audit/'],['ausearch','-ts','recent','--raw'],
                     ['grep','-c','SYSCALL','/var/log/audit/audit.log'],
                     ['grep','-c',key,'/var/log/audit/audit.log'],
                     ['grep',key,'/var/log/audit/audit.log'],
                     ['tail','-5','/var/log/audit/audit.log'],
                     ['ausearch','-k',key,'--input','/var/log/audit/audit.log','--raw'],
                     ['ausearch','-k',key,'-if','/var/log/audit/audit.log']]:
            diag=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            print(argv,'exit',diag.returncode,'\n',diag.stdout[-4000:],diag.stderr[-2000:],file=sys.stderr)
        raise AssertionError('missing attributable success/denied audit events')
    assert 'SHA256:' in (root/'sshd.log').read_text()
    assert list(jobs.iterdir())==[]
    print('PASS: real SSH/sudo broker, file isolation, fixed shell, transfer/TTY/forwarding denial, new-group-member inheritance, per-account audit attribution')
except BaseException:
    log=root/'sshd.log'
    if log.exists():print('sshd.log:\n'+log.read_text(errors='replace'),file=sys.stderr)
    raise
finally:
    if sshd is not None:
        sshd.terminate()
        try:sshd.wait(timeout=5)
        except subprocess.TimeoutExpired:sshd.kill();sshd.wait()
    for rule in rules:subprocess.run(['auditctl','-d',*rule[1:]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if sudoers.exists():sudoers.unlink()
    if config_dir.exists():shutil.rmtree(config_dir)
    for name in reversed(users):subprocess.run(['userdel','-r',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for group in reversed(groups):subprocess.run(['groupdel',group],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    shutil.rmtree(root)
