#!/usr/bin/python3
"""Real sshd/visudo parsers in private user/mount namespace; no live changes."""
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
for binary in ['bwrap','ssh-keygen','sshd','visudo']:
    if not shutil.which(binary): raise SystemExit('BLOCKED: missing '+binary)
render=runpy.run_path(str(ROOT/'render.py'))['render']
c=json.loads((ROOT/'example.json').read_text())
with tempfile.TemporaryDirectory(prefix='guard-config-test-') as directory:
    root=Path(directory)
    subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(root/'hostkey')],check=True)
    generated=render(c)
    (root/'sshd_config').write_text('HostKey '+str(root/'hostkey')+'\nUsePAM no\n'+generated['sshd-global.conf']+generated['sshd-match.conf'])
    (root/'sudoers').write_text(generated['sudoers'])
    (root/'sudo.conf').write_text('')
    (root/'passwd').write_text(Path('/etc/passwd').read_text()+'guard_limited:x:29001:29001::/nonexistent:/bin/sh\nguard_trusted:x:29002:29002::/nonexistent:/bin/sh\nguard_admin:x:29003:29003::/nonexistent:/bin/sh\n')
    (root/'group').write_text(Path('/etc/group').read_text()+'restricted_agents:x:29001:\ntrusted_agents:x:29002:guard_admin\nguard_admin:x:29003:\n')
    ns=['bwrap','--unshare-user','--uid','0','--gid','0','--ro-bind','/','/','--dev','/dev',
        '--tmpfs','/run','--dir','/run/sshd','--ro-bind',str(root/'group'),'/etc/group',
        '--ro-bind',str(root/'passwd'),'/etc/passwd','--ro-bind',str(root/'sudo.conf'),'/etc/sudo.conf']
    subprocess.run(ns+[shutil.which('sshd'),'-t','-f',str(root/'sshd_config')],check=True)
    for name in ['guard_limited','guard_trusted','guard_admin']:
        data=subprocess.check_output(ns+[shutil.which('sshd'),'-T','-f',str(root/'sshd_config'),'-C',f'user={name},host=localhost,addr=127.0.0.1'],text=True)
        v=dict(x.split(' ',1) for x in data.splitlines())
        limited=name=='guard_limited'
        assert v['forcecommand']==('/usr/local/bin/guard-ssh' if limited else 'none')
        assert v['permittty']==('no' if limited else 'yes')
        assert v['allowagentforwarding']=='yes'
        if limited:
            for k in ['allowtcpforwarding','allowstreamlocalforwarding','permituserrc','x11forwarding']: assert v[k]=='no'
    subprocess.run(ns+[shutil.which('visudo'),'-c','-f',str(root/'sudoers')],check=True)
print('PASS: sshd syntax, restricted/trusted/admin effective policy, sudoers syntax')
