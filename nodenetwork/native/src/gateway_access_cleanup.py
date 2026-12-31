"""One reviewed rollback of the attributed 2026-11-24 management access.

This never calls uninstall, root retirement, a runtime action or key creation.
It delegates access removal to the exact installed, hash-verified primitive.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

ROOT = Path('/opt/synergy')
CONTROL = ROOT/'tmp/controller'
POLICY_SHA = '85cb993c6a5e99b41480166a3a418dd9e668e3ef3d06bd0ac602bfdbc0b19513'
CONTROLLER_SHA = '2c6f3ca6e1f57e4af35ce4170c11f56f904af51042d092be90cb7ccba2a5e285'
RECORD_SHA = '64c89d965abf9a3904f41fcdc22e2aff3f8169dbced0d4dfcd8f3018ffa81bd5'
ACCOUNT = {'uid':61900,'gid':65534,'label':'Synergy NodeNetwork 346c9ac2118235897bc02388b63be67b'}
LINKS = {'sshd.conf':Path('/etc/ssh/sshd_config.d/synergy-nodenetwork.conf'),
         'sudoers':Path('/etc/sudoers.d/synergy-nodenetwork')}
def require(ok):
    if not ok: raise ValueError('Exact attributed access cleanup refused')
def digest(path):
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_nlink==1)
    return hashlib.sha256(path.read_bytes()).hexdigest()
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def state(unit):
    raw=subprocess.run(['/usr/bin/systemctl','show',unit,'-p','MainPID','-p','ActiveState'],capture_output=True,check=True,timeout=10,text=True).stdout
    return dict(line.split('=',1) for line in raw.splitlines())
def preserved():
    record=ROOT/'tmp/gateway-target/current-custody.json'
    require(digest(record)==RECORD_SHA)
    review=json.loads(record.read_bytes())['review']
    pins={**review['public'],**{'keys/apqe/'+k:v for k,v in review['custody'].items()}}
    require(all(digest(ROOT/k)==v for k,v in pins.items()))
    require(os.getxattr(ROOT,'user.synergy_installation').decode()=='346c9ac2118235897bc02388b63be67b')
    require(digest(Path('/etc/systemd/system/synergy-installation-guard.service'))=='1d278454c988709c6039a79ee6b72a2d0bf2d888d4063ca7c0f7032c34c2dc0f')
    relay=state('synergy-canary-rpc-relay.service'); guard=state('synergy-installation-guard.service')
    require(relay=={'ActiveState':'active','MainPID':'1262366'} and guard['ActiveState']=='active' and int(guard['MainPID'])>1)
    require(os.readlink('/proc/1262366/exe')==str(ROOT/'bin/synergy-node'))
    require(Path('/proc/1262366/cmdline').read_bytes().split(b'\0')[:-1]==[b'/opt/synergy/bin/synergy-node',b'canary-rpc-relay',b'serve',b'/opt/synergy/config/canary-rpc-relay.json'])
    for name in ['systemd/synergy-canary-rpc-relay.service','bin/synergy-node']:
        pins[name]=digest(ROOT/name)
    return hashlib.sha256(canonical({'pins':pins,'relay':relay,'guard':guard})).hexdigest()
def module():
    require(digest(CONTROL/'policy.json')==POLICY_SHA and digest(CONTROL/'controller.py')==CONTROLLER_SHA)
    policy=json.loads((CONTROL/'policy.json').read_bytes())
    require(policy['host_account']==ACCOUNT and not policy.get('qualified_operations'))
    require('management_authorization' not in policy['control_restoration'])
    require(policy['engineering_authorization']['sha256']=='c8424e903bee53d65699512f8bc089cf48d91840fed9864bfa953de624453151')
    require(not any((CONTROL/'grants').iterdir()) and not (CONTROL/'audit.jsonl').exists())
    for name,pin in policy['host_files'].items(): require(digest(CONTROL/'host'/name)==pin)
    for name,pin in policy['engine_files'].items(): require(digest(CONTROL/('controller.py' if name=='controller.py' else 'tools/'+name))==pin)
    sys.path[:0]=[str(CONTROL/'tools'),str(ROOT/'tools')]
    spec=importlib.util.spec_from_file_location('controller',CONTROL/'controller.py')
    value=importlib.util.module_from_spec(spec);sys.modules['controller']=value;spec.loader.exec_module(value)
    return value
def observe():
    require(os.geteuid()==0 and sys.platform=='linux')
    protected=preserved();native=module();plan=native.host_removal_plan(ROOT)
    require(plan is not None and plan[1]['account']==ACCOUNT)
    marker,intent,links,has_account=plan
    require(set(links)<=set(LINKS.values()))
    require(not subprocess.run(['/usr/bin/pgrep','-u','61900'],capture_output=True,timeout=10).stdout)
    return {'schema':'synergy-gateway-access-cleanup-v1','host':'167.86.83.83','account':ACCOUNT,
            'links':{str(path):str(CONTROL/'host'/name) for name,path in LINKS.items()},
            'controller_sha256':CONTROLLER_SHA,'policy_sha256':POLICY_SHA,'record_sha256':RECORD_SHA,
            'preserved_sha256':protected,'authorization_outcome':'rejected_before_write',
            'removed':not has_account and not links,'relay_pid':1262366},native
try:
    require(len(sys.argv) in (2,3) and sys.argv[1] in ('inspect','apply'))
    result,native=observe()
    review=hashlib.sha256(canonical(result)).hexdigest()
    if sys.argv[1]=='apply':
        require(len(sys.argv)==3 and sys.argv[2]==review and not result['removed'])
        native.remove_host_registrations(ROOT)
        final,_=observe()
        require(final['removed'] and final['preserved_sha256']==result['preserved_sha256'])
        result=final
    print(json.dumps({'version':1,'ok':True,'result':result,'review_sha256':review},sort_keys=True))
except Exception:
    print(json.dumps({'version':1,'ok':False,'error':'Exact access cleanup refused; inspect the original outcome without replay'}))
    sys.exit(1)
