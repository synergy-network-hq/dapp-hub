"""Exercise the exact pure host-observer branch with disposable local fixtures."""
import ast,contextlib,copy,hashlib,json,sys,tempfile,time,types,unittest
from pathlib import Path
import os
from unittest.mock import patch
SOURCE=Path(__file__).resolve().parents[1]/'src/upgrade_observation.py'
main=next(n for n in ast.parse(SOURCE.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='main')
branch=next(n for n in main.body if isinstance(n,ast.If) and ast.unparse(n.test)=="'vpn_renewal_unused' in wire")
CODE=compile(ast.Module(body=[branch],type_ignores=[]),str(SOURCE),'exec')
def digest(b):return hashlib.sha256(b).hexdigest()
class Observation(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);root=Path(self.temp.name);control=root/'tmp/controller';control.mkdir(parents=True);(control/'grants').mkdir()
  self.public_key='original-public-key';enrollment=json.dumps({'wireguard_public_key':self.public_key}).encode();binding=b'original-binding';self.policy={'authorization_files':{}}
  (control/'policy.json').write_bytes(b'original-policy');(control/'audit.jsonl').write_bytes(b'')
  self.preflight={'challenge':'a'*64,'node_stopped':True,'daemon_status':'NeedsLogin','mutation_performed':False,'binding':{'target':'original'},'provider_sha256':'b'*64,'wireguard_public_key':self.public_key,'original_enrollment_sha256':digest(enrollment),'original_server_binding_sha256':digest(binding)}
  self.identity=('retained-private-key','retained-ssh-key');(root/'vpn').mkdir();(root/'vpn/default.json').write_text(json.dumps(dict(zip(('PrivateKey','SSHKey'),self.identity))))
  self.scope=({'ActiveState':'active','MainPID':'123'},{'connected':False},(enrollment,binding,self.identity,None));self.live={'publicKey':self.public_key,'daemonStatus':'NeedsLogin'}
  c=types.SimpleNamespace(vpn_reauthorize_preflight=lambda r:copy.deepcopy(self.preflight),_vpn_resume_scope=lambda **k:self.scope)
  self.locked=False
  @contextlib.contextmanager
  def locked(root):
   self.locked=True
   try:yield
   finally:self.locked=False
  life=types.SimpleNamespace(_lifecycle_lock=locked)
  self.env={'exact_complete':True,'intent':None,'mismatch':[],'error':None,'preservation':lambda:{'unchanged':True},'preserved':{'unchanged':True},'wire':{'vpn_renewal_unused':'c'*64,'challenge':'a'*64},'request_digest':lambda r:digest(json.dumps(r,sort_keys=True,separators=(',',':')).encode()),'c':c,'life':life,'root':root,'control':control,'json':json,'pin':digest,'policy':self.policy,'public':lambda p:p.read_bytes(),'policy_bytes':b'original-policy','time':time}
 def run_branch(self):
  source=Path(os.environ.get('SYNERGY_NODE_ENGINE_ROOT', '/Volumes/PortableSSD/02-Synergy-Network/10-Consensus/20-Repositories/testnet-9969/01-Core-Protocol/node-platform/tools/linux-node')) / 'vpn.py';helper=next(n for n in ast.parse(source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='_same_profile_identity')
  def require(condition,message):
   assert self.locked and condition,message
  namespace={'Path':Path,'_profile_json':lambda p:json.loads(p.read_text()),'require':require};exec(compile(ast.Module(body=[helper],type_ignores=[]),str(source),'exec'),namespace)
  with patch.dict(sys.modules,{'synergy_linux':types.SimpleNamespace(native=lambda *a,**k:json.dumps(self.live)),'vpn':types.SimpleNamespace(_same_profile_identity=namespace['_same_profile_identity'])}):exec(CODE,self.env)
  return self.env['result']
 def test_exact_absence_is_pure_and_bound(self):
  before={p:p.read_bytes() for p in self.env['root'].rglob('*') if p.is_file()};r=self.run_branch();self.assertEqual(len(r),17);self.assertFalse(r['mutation_performed']);self.assertEqual(r['challenge'],'a'*64);self.assertEqual(r['wireguard_public_key'],self.public_key);self.assertEqual(before,{p:p.read_bytes() for p in self.env['root'].rglob('*') if p.is_file()})
 def test_needslogin_omitted_or_blank_live_key_uses_exact_retained_profile(self):
  for value in ('',None):
   self.live['publicKey']=value;self.assertTrue(self.run_branch()['identity_preserved'])
  del self.live['publicKey'];self.assertTrue(self.run_branch()['identity_preserved'])
  for key in ('PrivateKey','SSHKey'):
   p=self.env['root']/'vpn/default.json';original=p.read_bytes();profile=json.loads(original);profile[key]='foreign';p.write_text(json.dumps(profile))
   with self.assertRaises(AssertionError):self.run_branch()
   p.write_bytes(original)
  for value in ('foreign',False,[],{}):
   self.live['publicKey']=value
   with self.assertRaises(AssertionError):self.run_branch()
  self.live['publicKey']='';self.live['daemonStatus']='Connected'
  with self.assertRaises(AssertionError):self.run_branch()
 def test_each_staged_record_or_link_refuses(self):
  for relative in ('evidence/vpn-reauthorization.json','tmp/controller/vpn-reauthorization.json','tmp/controller/authorization/inputs/vpn-reauthorization-binding.json'):
   p=self.env['root']/relative;p.parent.mkdir(parents=True,exist_ok=True)
   for symlink in (False,True):
    if symlink:p.symlink_to(p.parent/'missing')
    else:p.write_bytes(b'existing')
    with self.assertRaises(AssertionError):self.run_branch()
    p.unlink()
 def test_any_reauthorization_audit_or_exact_grant_refuses(self):
  for operation in ('vpn_reauthorize','vpn_reauthorize_bind'):
   (self.env['control']/'audit.jsonl').write_text(json.dumps({'operation':operation,'request_sha256':'e'*64,'time':int(time.time())})+'\n')
   with self.assertRaises(AssertionError):self.run_branch()
  (self.env['control']/'audit.jsonl').write_bytes(b'');key=self.env['request_digest']({'version':1,'operation':'vpn_reauthorize','parameters':{'reauthorization_sha256':'c'*64}});(self.env['control']/'grants'/(key+'.json')).write_bytes(b'grant')
  with self.assertRaises(AssertionError):self.run_branch()
 def test_identity_preflight_policy_or_installation_drift_refuses(self):
  for key,value in [('wireguard_public_key','foreign'),('original_enrollment_sha256','f'*64),('original_server_binding_sha256','f'*64),('challenge','d'*64),('node_stopped',False),('mutation_performed',True),('daemon_status','Connected')]:
   original=self.preflight[key];self.preflight[key]=value
   with self.assertRaises(AssertionError):self.run_branch()
   self.preflight[key]=original
  for key,value in [('exact_complete',False),('intent',{'pending':True}),('mismatch',['bin/node']),('error','conformance')]:
   original=self.env[key];self.env[key]=value
   with self.assertRaises(AssertionError):self.run_branch()
   self.env[key]=original
  self.live['publicKey']='foreign'
  with self.assertRaises(AssertionError):self.run_branch()
  self.live['publicKey']=self.public_key;self.policy['authorization_files']['vpn-reauthorization.json']='pin'
  with self.assertRaises(AssertionError):self.run_branch()
if __name__=='__main__':unittest.main()
