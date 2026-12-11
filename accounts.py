#!/usr/bin/python3 -I
"""Conservative account cleanup: plan by default, narrowly checked apply.

Run only after references, ACLs, ownership and login evidence were reviewed.
No recursive chmod/chown, no home deletion, no live SSH service changes.
"""
import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import time


def check(ok,message):
    if not ok: raise RuntimeError(message)


def members(group):
    g=grp.getgrnam(group)
    return set(g.gr_mem)|{p.pw_name for p in pwd.getpwall() if p.pw_gid==g.gr_gid}


def preflight(c):
    stale=c['stale_user']; empty=c['stale_group']; admin=c['administrator']
    p=pwd.getpwnam(stale['name']);g=grp.getgrnam(empty['name'])
    check(p.pw_uid==stale['uid'] and p.pw_dir==stale['home'],'stale account identity changed')
    check(p.pw_gid==grp.getgrnam(c['restricted_group']).gr_gid,'unexpected primary group')
    check(g.gr_gid==empty['gid'] and not members(g.gr_name),'stale group is not empty')
    check(not list(Path(p.pw_dir).iterdir()),'stale home is not empty; retain and review')
    check(not Path('/var/lib/systemd/linger',p.pw_name).exists(),'lingering user service exists')
    check(subprocess.run(['/usr/bin/pgrep','-u',str(p.pw_uid)],stdout=subprocess.DEVNULL).returncode==1,'stale user has processes or process check failed')
    check(pwd.getpwnam(admin).pw_gid!=grp.getgrnam(c['restricted_group']).gr_gid,'administrator primary group is restricted')
    # Re-scan relevant configured files, never emit their content.
    needles=[re.compile(rb'(?<![A-Za-z0-9_-])'+str(x).encode()+rb'(?![A-Za-z0-9_-])')
             for x in (p.pw_name,p.pw_uid,g.gr_name,g.gr_gid)]
    for root in c['reference_roots']:
        root=Path(root)
        if not root.exists(): continue
        paths=root.rglob('*') if root.is_dir() else [root]
        for file in paths:
            if file.is_symlink():
                check(not any(n.search(os.readlink(file).encode()) for n in needles),'reference in link target')
            elif file.is_file():
                check(file.stat().st_size<=8*1024*1024,'oversized reference file requires review')
                check(not any(n.search(file.read_bytes()) for n in needles),'configuration reference found')
    check(c.get('ownership_acl_login_reviewed') is True,'ownership, ACL and login review not signed off')
    check(c.get('administrator_access_reviewed') is True,'administrator group-access review not signed off')
    privileged=[]
    for user in sorted(members(c['trusted_group'])-{admin}):
        if user in members(c['docker_group']):
            check(pwd.getpwnam(user).pw_gid!=grp.getgrnam(c['docker_group']).gr_gid,'Docker is a primary group')
            privileged.append(user)
    return privileged


def main():
    p=argparse.ArgumentParser();p.add_argument('instance');p.add_argument('--apply',action='store_true');p.add_argument('--backup')
    a=p.parse_args();c=json.loads(Path(a.instance).read_text())
    if not a.apply:
        print(json.dumps({'actions':['remove administrator supplementary restricted group',
              'remove Docker membership for trusted agents except administrator',
              'set fixed restricted login shell','delete verified dormant account, retaining its home','delete verified empty group'],
              'requires':'root preflight, private backup, reviewed ownership/ACL/login evidence; existing sessions must be drained'},indent=2))
        return
    check(os.geteuid()==0,'root required for apply')
    import runpy
    ns=runpy.run_path(str(Path(__file__).with_name('guard.py')))
    ns['trusted_path'](a.instance)
    check(a.backup,'private backup directory required')
    backup=Path(a.backup);check(backup.is_absolute() and not backup.exists(),'fresh absolute backup directory required')
    ns['trusted_path'](str(backup.parent))
    agents=preflight(c)
    ns['trusted_path'](c['restricted_shell'])
    check(os.access(c['restricted_shell'],os.X_OK),'fixed shell not installed')
    shell_users=members(c['restricted_group'])-{c['administrator'],c['stale_user']['name']}
    backup.mkdir(mode=0o700)
    # Exact full account databases are recovery evidence, never blindly copied
    # over live databases during rollback; restore selected entries manually.
    for name in ('passwd','group','shadow','gshadow'):
        target=backup/name
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f:f.write(Path('/etc',name).read_bytes())
    (backup/'plan.json').write_text(json.dumps({'time':int(time.time()),'docker_members':agents,'shells':{u:pwd.getpwnam(u).pw_shell for u in shell_users},'instance':c}))
    os.chmod(backup/'plan.json',0o600)
    commands=[]
    if c['administrator'] in members(c['restricted_group']):
        commands.append(['/usr/bin/gpasswd','-d',c['administrator'],c['restricted_group']])
    commands += [['/usr/bin/gpasswd','-d',u,c['docker_group']] for u in agents]
    commands += [['/usr/sbin/usermod','-s',c['restricted_shell'],u] for u in sorted(shell_users)]
    commands += [['/usr/sbin/userdel',c['stale_user']['name']],['/usr/sbin/groupdel',c['stale_group']['name']]]
    for command in commands:
        subprocess.run(command,check=True)
    print('Account database updated; existing processes retain old groups until terminated. Verify fresh logins.')

if __name__=='__main__':
    try:main()
    except Exception:
        sys.exit('Account operation stopped; inspect private backup and local state before retrying.')
