#!/usr/bin/python3 -I
"""Explicit two-phase deployment with private file rollback journal.

Default is a plan. No account/mount changes are hidden inside installation.
"""
import argparse
import base64
import grp
import json
import os
from pathlib import Path
import pwd
import runpy
import stat
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/'guard.py'))
R=runpy.run_path(str(HERE/'render.py'))


def check(ok,why):
    if not ok: raise RuntimeError(why)


def command(argv):
    return subprocess.run(argv,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True).stdout


def plan(c,phase):
    generated=R['render'](c)
    files={}
    if phase=='monitor':
        for name in ['guard.py','watch.py','telegram.py']:
            files[c['library']+'/'+name]=((HERE/name).read_bytes(),0o755)
        for name in ['guard-shell','guard-ssh']:
            files[c['bin_dir']+'/'+name]=(generated[name].encode(),0o755)
        files['/etc/agent-guard/policy.json']=(generated['policy.json'].encode(),0o644)
        files['/etc/audit/rules.d/70-agent-guard.rules']=(generated['70-agent-guard.rules'].encode(),0o600)
        files['/etc/systemd/system/agent-guard-watch.service']=(generated['agent-guard-watch.service'].encode(),0o644)
    else:
        for name in ['guard-shell','guard-ssh','safe-docker',*['guard-'+tool for tool in c['tools']]]:
            files[c['bin_dir']+'/'+name]=(generated[name].encode(),0o755)
        files['/etc/sudoers.d/70-agent-guard']=(generated['sudoers'].encode(),0o440)
        for path in c.get('legacy_sudoers',[]):
            check(Path(path).parent==Path('/etc/sudoers.d') and Path(path).name!='70-agent-guard','invalid legacy sudoers path')
            files[path]=(None,None)
        main=Path('/etc/ssh/sshd_config').read_text()
        check('# BEGIN AGENT-GUARD' not in main,'already installed; review existing state')
        files['/etc/ssh/sshd_config']=(('# BEGIN AGENT-GUARD GLOBAL\n'+generated['sshd-global.conf']+
            '# END AGENT-GUARD GLOBAL\n'+main+'\n# BEGIN AGENT-GUARD MATCH\n'+generated['sshd-match.conf']+
            '# END AGENT-GUARD MATCH\n').encode(),0o644)
    return files


def write_file(path,data,mode,uid=0,gid=0):
    p=Path(path)
    G['trusted_path'](str(p.parent))
    if p.exists():
        check(not p.is_symlink() and p.is_file(),'destination must be a regular file')
    if data is None:
        if p.exists(): p.unlink()
        return
    fd,name=tempfile.mkstemp(prefix='.guard-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
            os.fchmod(f.fileno(),mode);os.fchown(f.fileno(),uid,gid)
        os.replace(name,p)
    finally:
        if os.path.exists(name):os.unlink(name)


def journal(files,destination,phase):
    p=Path(destination)
    check(p.is_absolute() and not p.exists(),'fresh journal path required')
    G['trusted_path'](str(p.parent))
    records=[]
    for name in files:
        file=Path(name)
        if file.exists():
            G['trusted_path'](name)
            s=file.stat()
            check(file.is_file(),'backup requires regular file')
            records.append(dict(path=name,data=base64.b64encode(file.read_bytes()).decode(),mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid))
        else:records.append(dict(path=name,data=None,mode=None,uid=0,gid=0))
    write_file(str(p),json.dumps(dict(phase=phase,records=records)).encode(),0o600)


def restore(path):
    G['trusted_path'](path)
    j=json.loads(Path(path).read_text())
    for item in reversed(j['records']):
        data=None if item['data'] is None else base64.b64decode(item['data'],validate=True)
        write_file(item['path'],data,item['mode'],item['uid'],item['gid'])
    return j['phase']


def effective(c):
    restricted=grp.getgrnam(c['restricted_group'])
    names=set(restricted.gr_mem)|{p.pw_name for p in pwd.getpwall() if p.pw_gid==restricted.gr_gid}
    check(names,'no restricted accounts to verify')
    for name in names:
        check(pwd.getpwnam(name).pw_shell==c['bin_dir']+'/guard-shell','unsafe restricted login shell')
    check(c['run_as'] not in names,'tool owner still belongs to restricted group')
    trusted=grp.getgrnam(c['trusted_group'])
    safe=set(trusted.gr_mem)|{p.pw_name for p in pwd.getpwall() if p.pw_gid==trusted.gr_gid}|{c['run_as']}
    check(not names&safe,'overlapping trusted/restricted groups')
    command(['/usr/sbin/sshd','-t'])
    for name in names|safe:
        data=command(['/usr/sbin/sshd','-T','-C',f'user={name},host=localhost,addr=127.0.0.1'])
        values=dict(line.split(' ',1) for line in data.splitlines())
        check(values['allowagentforwarding']=='yes','agent forwarding disabled')
        expected=c['bin_dir']+'/guard-ssh' if name in names else 'none'
        check(values['forcecommand']==expected,'unexpected ForceCommand')
        if name in names:
            for key in ['permittty','allowtcpforwarding','allowstreamlocalforwarding','x11forwarding','permituserrc']:
                check(values[key]=='no','restricted SSH property failed')


def remove_own_audit_rules():
    # These two keys are reserved by this package; never delete unrelated rules.
    for key in ("guard_tree","guard_exec"):
        command(["/usr/sbin/auditctl","-D","-k",key])


def apply(c,phase,backup,receipts):
    check(os.geteuid()==0,'root required')
    G['trusted_path'](str(HERE),owners=(0,pwd.getpwnam(c['run_as']).pw_uid))
    for name in ['guard.py','watch.py','telegram.py','render.py','deploy.py']:
        G['trusted_path'](str(HERE/name),owners=(0,pwd.getpwnam(c['run_as']).pw_uid))
    files=plan(c,phase)
    if phase=='access':
        G['trusted_path'](receipts)
        gates=json.loads(Path(receipts).read_text())
        for key in ['isolated_login_e2e','tool_workflow_e2e','telegram_e2e','audit_attribution',
                    'groups_reconciled','mounts_permissions_reconciled','clients_migrated']:
            check(gates.get(key) is True,'access gate incomplete: '+key)
        check(json.loads(Path('/etc/agent-guard/policy.json').read_text())==c,'installed policy differs')
    # All directories are explicit: administrator prepares/reviews ownership,
    # rather than mkdir/chown recursively over unreviewed existing trees.
    for name in files: G['trusted_path'](str(Path(name).parent))
    if phase=='monitor':
        for item in c['protected']:check(Path(item['path']).exists(),'protected path missing')
        command(['/usr/sbin/auditctl','-s'])
        current=command(['/usr/sbin/auditctl','-l'])
        check('guard_tree' not in current and 'guard_exec' not in current,'reserved audit key already exists')
    journal(files,backup,phase)
    try:
        for name,(data,mode) in files.items():write_file(name,data,mode)
        if phase=='monitor':
            command(['/usr/sbin/augenrules','--check'])
            command(['/usr/sbin/augenrules','--load'])
            command(['/usr/bin/systemctl','daemon-reload'])
            # Baseline, credential provisioning and e2e tests remain explicit.
            print('Monitoring files installed; create reviewed baseline, test transport, then enable service.')
        else:
            command(['/usr/sbin/visudo','-c'])
            effective(c)
            command(['/usr/bin/systemctl','reload','ssh'])
            print('Access configuration loaded; immediately verify fresh real-user sessions.')
    except Exception:
        restore(backup)
        if phase=='monitor':
            # Also restore the runtime rule set, without globally deleting rules.
            remove_own_audit_rules()
            subprocess.run(['/usr/sbin/augenrules','--load'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            subprocess.run(['/usr/bin/systemctl','daemon-reload'])
        raise


def main():
    p=argparse.ArgumentParser()
    p.add_argument('phase',choices=['monitor','access','rollback'])
    p.add_argument('policy');p.add_argument('--apply',action='store_true')
    p.add_argument('--journal');p.add_argument('--receipts')
    a=p.parse_args()
    c=json.loads(Path(a.policy).read_text())
    if not a.apply:
        print(json.dumps({'phase':a.phase,'files':list(plan(c,a.phase)) if a.phase!='rollback' else [],'applied':False},indent=2));return
    check(a.journal,'private journal required')
    check(os.geteuid()==0,'root required')
    G['trusted_path'](a.policy)
    if a.phase=='rollback':
        phase=restore(a.journal)
        if phase=='access':
            command(['/usr/sbin/visudo','-c']);command(['/usr/sbin/sshd','-t']);command(['/usr/bin/systemctl','reload','ssh'])
        else:
            command(['/usr/bin/systemctl','disable','--now','agent-guard-watch.service'])
            remove_own_audit_rules()
            command(['/usr/sbin/augenrules','--load']);command(['/usr/bin/systemctl','daemon-reload'])
    else:apply(c,a.phase,a.journal,a.receipts)

if __name__=='__main__':
    try:main()
    except Exception:
        sys.exit('Deployment stopped. Inspect private journal and system state; no further stages applied.')
