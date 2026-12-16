#!/usr/bin/env python3
"""Controlled systemctl adapter: policy/dispatch tests, not native service proof."""
import json
import re
import sys
from pathlib import Path
p = Path('/tmp/usbguard-fixture/service.json')
s = json.loads(p.read_bytes().decode())
a = sys.argv[1:]
verbs = ['list-units', 'list-unit-files', 'show', 'is-active', 'is-enabled', 'try-restart', 'restart', 'start', 'stop', 'enable', 'disable', 'mask', 'unmask', 'daemon-reload', 'status']
v = next((x for x in a if x in verbs), '')
s.setdefault('calls', []).append(a)
def save():
    p.write_text(json.dumps(s))
def end(text='', rc=0):
    save()
    if text:
        print(text)
    sys.exit(rc)
active = s.get('state', 'inactive') == 'active'
status = s.get('status', 'enabled')
exists = s.get('exists', True)
if v == 'list-units':
    if exists:
        end('usbguard.service loaded %s %s USBGuard daemon' % ('active' if active else 'inactive', 'running' if active else 'dead'))
    end()
if v == 'list-unit-files':
    end('usbguard.service '+status if exists else '')
if v == 'show':
    data = {'Id':'usbguard.service', 'Names':'usbguard.service', 'LoadState':('masked' if status.startswith('masked') else 'loaded') if exists else 'not-found', 'ActiveState':'active' if active else s.get('state','inactive'), 'SubState':'running' if active else 'dead', 'UnitFileState':status, 'CanReload':'no', 'CanStart':'yes', 'CanStop':'yes', 'Result':'success'}
    props = [x.split('=',1)[1] for x in a if x.startswith('--property=')]
    end('\n'.join(k+'='+val for k,val in data.items() if not props or k in props))
if v == 'is-active': end('active' if active else 'inactive', 0 if active else 3)
if v == 'is-enabled': end(status, 0 if status == 'enabled' else 1)
if v in ['try-restart','restart','start']:
    if s.get('stop_before_restart'):
        s['state'] = 'inactive'
        active = False
    if v == 'try-restart' and not active:
        end()
    if status.startswith('masked'):
        end('Unit is masked', 1)
    if s.get('fail_restart'):
        s['state'] = 'failed'
        s['failed_restarts'] = s.get('failed_restarts',0)+1
        end('Injected restart failure',1)
    s['restarts'] = s.get('restarts',0)+1
    if not active:
        s['starts'] = s.get('starts',0)+1
    s['state'] = 'active'
    conf = Path('/etc/usbguard/usbguard-daemon.conf').read_bytes().decode()
    matches = re.findall(r'(?m)^[ \t\f\v\r]*AuditBackend[ \t\f\v\r]*=([^\n]*)',conf)
    s['backend'] = matches[-1].strip(' \t\f\v\r') if matches else 'FileAudit'
    end()
if v == 'stop':
    s['state']='inactive'
    end()
if v in ['enable','disable','mask','unmask']:
    s['status']={'enable':'enabled','disable':'disabled','mask':'masked','unmask':'disabled'}[v]
    end()
if v == 'daemon-reload':end()
if v == 'status':end('active' if active else 'inactive',0 if active else 3)
end('Unsupported fixture command: '+repr(a),42)
