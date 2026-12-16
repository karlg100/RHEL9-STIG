#!/usr/bin/env python3
"""Actual selected Ansible tasks with RPM facts and a controlled service adapter.

This verifies Ansible decisions, file changes and activation dispatch. It does
not constitute native daemon, Linux Audit, hardware or whole-role acceptance.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
import yaml

ap=argparse.ArgumentParser()
ap.add_argument('--version',type=int,required=True)
ap.add_argument('--repo',type=Path,required=True)
ap.add_argument('--baseline',type=Path,required=True)
ap.add_argument('--out',type=Path,required=True)
ap.add_argument('--managed-python',default=sys.executable)
args=ap.parse_args()
v=args.version
spec={8:('tasks/Cat_3/RHEL-08-030xxx.yml','RHEL-08-030603','rhel8stig_030603','rhel8stig_cat3'),9:('tasks/Cat3/RHEL-09-2xxxxx.yml','RHEL-09-291025','rhel_09_291025','rhel9stig_cat3'),10:('tasks/Cat2/RHEL-10-200xxx.yml','RHEL-10-200563','rhel10stig_200563','rhel10stig_cat2')}[v]
rel,rule,flag,cat=spec
source=args.repo/rel
source_bytes=source.read_bytes()
source_sha256=hashlib.sha256(source_bytes).hexdigest()
all_tasks=yaml.safe_load(source_bytes)
candidate=next(t for t in all_tasks if rule+' |' in t.get('name',''))
baseline=json.loads(args.baseline.read_text())['task']
handlers=yaml.safe_load((args.repo/'handlers/main.yml').read_text())
handlers=[h for h in handlers if 'usbguard' in h.get('name','').lower()]
args.out.mkdir(parents=True,exist_ok=True)
work=Path('/tmp/usbguard-fixture')
work.mkdir(exist_ok=True)
conf=Path('/etc/usbguard/usbguard-daemon.conf')
conf.parent.mkdir(exist_ok=True)
state=work/'service.json'
(work/'ansible.cfg').write_text('[defaults]\nretry_files_enabled = False\n')
results=[]
base_text=b'# Keep this comment\nAuditBackend=FileAudit\nImplicitPolicyTarget=block\n'

def setup(content=base_text,active=True,status='enabled',mode=0o640,symlink=False,**extra):
    if conf.is_symlink() or conf.is_file():conf.unlink()
    elif conf.exists():conf.rmdir()
    target=work/'daemon-target.conf'
    if target.exists():target.unlink()
    if content is not None:
        if symlink:
            target.write_bytes(content)
            os.chmod(target,mode)
            conf.symlink_to(target)
        else:
            conf.write_bytes(content)
            os.chmod(conf,mode)
    state.write_text(json.dumps(dict(state='active' if active else 'inactive',status=status,backend='FileAudit',restarts=0,starts=0,**extra)))

def run(name,task=candidate,check=False,variables=None,seed_stale_services=False):
    variables={flag:True,cat:True,'rhel10stig_auditd_required':True,'ansible_service_mgr':'systemd','ansible_python_interpreter':args.managed_python,**(variables or {})}
    play=[{'name':'Selected USBGuard audit task','hosts':'localhost','connection':'local','gather_facts':False,'vars':variables,'tasks':[{'name':'Native category selection','when':cat,'block':[task]}],'handlers':handlers}]
    if seed_stale_services:
        play[0]['pre_tasks']=[
            {'name':'Seed earlier actual service facts','ansible.builtin.service_facts':None},
            {'name':'Make subsequent discovery empty','ansible.builtin.command':{'argv':[args.managed_python,'-c',"from pathlib import Path;import json;p=Path('/tmp/usbguard-fixture/service.json');s=json.loads(p.read_text());s.update(state='inactive',exists=False);p.write_text(json.dumps(s))"]},'changed_when':False},
        ]
    p=work/'play.yml';p.write_text(yaml.safe_dump(play,sort_keys=False))
    env=dict(os.environ,ANSIBLE_NOCOLOR='1',ANSIBLE_CONFIG='/tmp/usbguard-fixture/ansible.cfg',ANSIBLE_LOCAL_TEMP='/tmp/ansible-local',ANSIBLE_REMOTE_TEMP='/tmp/ansible-remote')
    proc=subprocess.run(['ansible-playbook','-i','localhost,',str(p)]+(['--check'] if check else []),text=True,capture_output=True,env=env)
    (args.out/(name+'.log')).write_text(proc.stdout+'\n'+proc.stderr)
    return proc.returncode, json.loads(state.read_text()), conf.read_bytes() if conf.exists() and conf.is_file() else None

def record(name,ok,detail=''):
    results.append({'case':name,'passed':bool(ok),'detail':detail})
    print(('PASS ' if ok else 'FAIL ')+name+(' '+detail if detail else ''),flush=True)
    if not ok:
        (args.out/'results.json').write_text(json.dumps(results,indent=2))

def valid(data):
    vals=re.findall(rb'(?m)^[ \t\f\v\r]*AuditBackend[ \t\f\v\r]*=([^\n]*)',data or b'')
    return len(vals)==1 and vals[0].strip(b' \t\f\v\r')==b'LinuxAudit' and re.search(rb'(?m)^AuditBackend=LinuxAudit$',data) is not None

# Reproduce each role's actual baseline defect.
setup(active=True)
rc,s,b=run('baseline-running',task=baseline)
if v in (8,9):record('baseline-missing-activation',rc==0 and s['restarts']==0 and s['backend']=='FileAudit' and valid(b))
else:
    setup(active=False)
    rc,s,b=run('baseline-stopped',task=baseline)
    record('baseline-starts-stopped-daemon',rc==0 and s['starts']==1 and s['state']=='active')

setup()
rc,s,b=run('changed-running')
record('changed-running',rc==0 and valid(b) and s['restarts']==1 and s['starts']==0 and s['backend']=='LinuxAudit')
original=b
rc,s,b=run('idempotent-rerun')
record('idempotent-rerun',rc==0 and b==original and s['restarts']==1)

for name,content in [
 ('compliant-middle',b'# Keep\nAuditBackend=LinuxAudit\nImplicitPolicyTarget=block\n'),
 ('compliant-spaced',b'# Keep\n\tAuditBackend \t= LinuxAudit\t\nImplicitPolicyTarget=block\n'),
 ('compliant-crlf',b'# Keep\r\nAuditBackend=LinuxAudit\r\nImplicitPolicyTarget=block\r\n'),
 ('compliant-extended-whitespace',b'# Keep\n\v\f\rAuditBackend\f\r=\vLinuxAudit\f\r\nImplicitPolicyTarget=block\n'),
 ('compliant-no-final-newline',b'# Keep\nAuditBackend=LinuxAudit'),
]:
    setup(content=content)
    rc,s,b=run(name)
    expected=re.sub(rb'(?m)^[ \t\f\v\r]*AuditBackend[ \t\f\v\r]*=[^\n]*',b'AuditBackend=LinuxAudit',content)
    record(name,rc==0 and b==expected and valid(b) and s['restarts']==0)
    prior=b
    rc,s,b=run(name+'-rerun')
    record(name+'-rerun',rc==0 and b==prior and s['restarts']==0)

for name,content in [
 ('duplicates-spaced',b'# Keep\nAuditBackend=FileAudit\nAuditBackend = FileAudit\nImplicitPolicyTarget=block\n'),
 ('duplicate-leading-vt',b'AuditBackend=LinuxAudit\n\vAuditBackend=FileAudit\n'),
 ('duplicate-leading-ff',b'AuditBackend=LinuxAudit\n\fAuditBackend=FileAudit\n'),
 ('duplicate-leading-cr',b'AuditBackend=LinuxAudit\n\rAuditBackend=FileAudit\n'),
 ('duplicate-key-ff',b'AuditBackend=LinuxAudit\nAuditBackend\f=FileAudit\n'),
 ('duplicate-key-cr',b'AuditBackend=LinuxAudit\nAuditBackend\r=FileAudit\n'),
 ('value-extended-whitespace',b'# Keep\nAuditBackend=\vFileAudit\f\r\n'),
 ('value-nbsp',b'# Keep\nAuditBackend=LinuxAudit\xc2\xa0\n'),
 ('value-em-space',b'# Keep\nAuditBackend=LinuxAudit\xe2\x80\x83\n'),
 ('duplicates-compliant',b'AuditBackend=LinuxAudit\n# Keep\nAuditBackend=LinuxAudit\n'),
 ('comments-and-tabs',b'# AuditBackend=FileAudit\n\tAuditBackend\t=\tFileAudit\nImplicitPolicyTarget=block\n'),
 ('missing-setting',b'# Keep\nImplicitPolicyTarget=block\n'),
 ('missing-setting-no-eof',b'# Keep\nImplicitPolicyTarget=block'),
 ('crlf-change',b'# Keep\r\nAuditBackend = FileAudit\r\nImplicitPolicyTarget=block\r\n'),
 ('literal-template-comment',b'# literal {{ undefined_value }} and {% preserve %}\nAuditBackend=FileAudit\n'),
]:
    setup(content=content)
    rc,s,b=run(name)
    stripped=re.sub(rb'(?m)^[ \t\f\v\r]*AuditBackend[ \t\f\v\r]*=[^\n]*(?:\n|$)',b'',content)
    got_stripped=re.sub(rb'(?m)^[ \t\f\v\r]*AuditBackend[ \t\f\v\r]*=[^\n]*(?:\n|$)',b'',b or b'')
    record(name,rc==0 and valid(b) and s['restarts']==1 and got_stripped.rstrip(b'\r\n')==stripped.rstrip(b'\r\n'))

for name,active,status in [('stopped',False,'disabled'),('masked-stopped',False,'masked'),('masked-running',True,'masked'),('masked-runtime-running',True,'masked-runtime')]:
    setup(active=active,status=status)
    rc,s,b=run(name)
    record(name,rc==0 and valid(b) and s['restarts']==0 and s['starts']==0 and s['state']==('active' if active else 'inactive') and s['status']==status)

setup(exists=False)
rc,s,b=run('missing-service-discovery')
record('missing-service-discovery',rc==0 and valid(b) and s['starts']==0 and s['restarts']==0)

setup()
rc,s,b=run('missing-discovery-stale-cache',seed_stale_services=True)
record('missing-discovery-stale-cache',rc==0 and valid(b) and s['starts']==0 and s['restarts']==0 and not any('try-restart' in call for call in s.get('calls',[])))

setup(stop_before_restart=True)
rc,s,b=run('concurrently-stopped')
record('concurrently-stopped',rc==0 and valid(b) and s['starts']==0 and s['restarts']==0 and s['state']=='inactive')

setup(content=None)
rc,s,b=run('missing-config')
record('missing-config',rc==0 and b is None and s['restarts']==0)
setup(content=None)
rc,s,b=run('missing-config-check',check=True)
record('missing-config-check',rc==0 and b is None and s['restarts']==0)

setup(symlink=True)
link=os.readlink(conf)
rc,s,b=run('symlink')
record('symlink',rc==0 and valid(b) and conf.is_symlink() and os.readlink(conf)==link and s['restarts']==1 and (conf.stat().st_mode&0o777)==(0o600 if v==8 else 0o640))

setup()
rc,s,b=run('check-mode',check=True)
record('check-mode',rc==0 and b==base_text and s['restarts']==0 and s['state']=='active')

for name,variables in [('rule-disabled',{flag:False}),('category-disabled',{cat:False})]+([('auditd-disabled',{'rhel10stig_auditd_required':False})] if v==10 else []):
    setup()
    rc,s,b=run(name,variables=variables)
    record(name,rc==0 and b==base_text and s['restarts']==0 and not s.get('calls'))

setup(fail_restart=True)
rc,s,b=run('restart-failure')
record('restart-failure',rc!=0 and b==base_text and s.get('failed_restarts')==1 and s['starts']==0)
# Explicitly restore the originally-active service, as an operator would after
# resolving the service failure; the audit rule does not start failed services.
s.update(state='active',fail_restart=False)
state.write_text(json.dumps(s))
rc,s,b=run('restart-retry')
record('restart-retry',rc==0 and valid(b) and s['restarts']==1 and s['backend']=='LinuxAudit')

# Missing package is tested against real RPM package facts, even if an orphan
# configuration file remains. The container is disposable and dedicated.
r=subprocess.run(['rpm','-e','--nodeps','usbguard'],capture_output=True,text=True)
if r.returncode:raise RuntimeError(r.stderr)
setup()
rc,s,b=run('missing-package-with-config')
record('missing-package-with-config',rc==0 and b==base_text and s['restarts']==0 and not s.get('calls'))
setup(content=None)
rc,s,b=run('missing-package-and-config')
record('missing-package-and-config',rc==0 and b is None and s['restarts']==0)
setup(content=None)
rc,s,b=run('missing-package-check',check=True)
record('missing-package-check',rc==0 and b is None and s['restarts']==0)

assert source.read_bytes()==source_bytes, 'Source changed during test execution'
(args.out/'results.json').write_text(json.dumps({'role':v,'source_sha256':source_sha256,'results':results,'passed':sum(x['passed'] for x in results),'total':len(results)},indent=2))
raise SystemExit(0 if all(x['passed'] for x in results) else 1)
