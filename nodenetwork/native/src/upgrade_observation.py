"""Fixed read-only observation of one native-managed software upgrade."""
import ast,base64,hashlib,json,os,stat,sys,time
from pathlib import Path

def pin(data): return hashlib.sha256(data).hexdigest()
def public(path, bound=1048576):
 s=path.lstat()
 assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022 and s.st_size<=bound and path.resolve()==path
 return path.read_bytes()
def exact_completed(root,ctx,request,receipt,sealed,completed,life,policy):
 base={'format','root','old_package_sha256','new_package_sha256','resumed','consensus_started','automatic_restart'}
 known={'preserved_validator_relay','preserved_validator_superset_guard'}
 if not isinstance(completed,dict) or not base<=set(completed) or set(completed)-base-known:return False
 extra=set(completed)&known
 assert len(extra)<=1 and extra==set(receipt)&known
 if completed['format']!='synergy-software-upgrade-completed-v1' or completed['root']!=str(root) or completed['old_package_sha256']!=ctx['old_manifest_sha256'] or completed['new_package_sha256']!=request['parameters']['manifest_sha256'] or completed['consensus_started'] is not False or completed['automatic_restart'] is not False or type(completed['resumed']) is not bool:return False
 if extra:
  import validator_relay_preservation as preserved
  assert pin(public(root/'tmp/controller/tools/validator_relay_preservation.py'))==policy['engine_files']['validator_relay_preservation.py']==sealed['files']['tools/validator_relay_preservation.py']
  field=next(iter(extra));relay=field=='preserved_validator_relay'
  host='62.146.182.208' if relay else '62.146.182.209';node='validator-02' if relay else 'validator-03'
  origin=preserved.ORIGINAL if relay else preserved.SUPERSET_PACKAGE
  assert ctx['target']['kind']=='remote' and not ctx['target'].get('guest') and ctx['target']['host']==host and ctx['target'].get('port',22)==22 and ctx['target']['root']==str(root)=='/opt/synergy'
  assert (receipt['role'],receipt['network_id'],receipt['chain_id'],receipt['node_name'])==('validator','synergy-posy-canary-20261117',99999,node)
  assert completed['old_package_sha256'] in (origin,preserved.TOOLING_PREDECESSOR) and receipt['package_sha256']==completed['new_package_sha256']=='08c5a96e55661e6ef1db05742ae5095aee0a9c086bc244b7c26ddefa8760dec8'
  expected=preserved.relay_lineage() if relay else preserved.superset_lineage()
  assert completed[field]==receipt[field]==expected
  if relay:assert preserved.inspect(root,life,installed=(receipt,sealed))==expected
  else:
   import root_guard
   assert preserved.superset_guard(root,policy,receipt,sealed,sealed,root_guard)==expected
 return True

def main():
 wire=json.loads(sys.stdin.buffer.read(2097153));assert set(wire) in ({'context','adoption','request','challenge','manifest_json','complete'},{'context','adoption','request','challenge','manifest_json','complete','vpn_resume_failure'},{'context','adoption','request','challenge','manifest_json','complete','vpn_renewal_unused'}) and type(wire['complete']) is bool
 assert 'vpn_resume_failure' not in wire or wire['vpn_resume_failure'] is True and wire['complete'] is False
 assert 'vpn_renewal_unused' not in wire or isinstance(wire['vpn_renewal_unused'],str) and len(wire['vpn_renewal_unused'])==64 and all(c in '0123456789abcdef' for c in wire['vpn_renewal_unused']) and wire['complete'] is False
 root=Path('/opt/synergy');control=root/'tmp/controller';ctx=wire['context'];request=wire['request'];adopt=wire['adoption'];old=adopt['previous_selection']
 assert int(time.time())<=ctx['expires_at']<=int(time.time())+300
 assert request['operation']=='upgrade' and request['version']==1 and set(request['parameters'])=={'release_id','manifest_sha256'}
 policy_bytes=public(control/'policy.json');policy=json.loads(policy_bytes)
 assert policy['engineering_initial_authorization_sha256']==ctx['initial_sha256'] and policy['engineering_authorization']['sha256']==ctx['parent_sha256']
 assert policy['validator_formation_sha256']==ctx['formation_sha256'] and policy['engineering_target']==ctx['target'] and policy['engineering_update']==adopt
 assert request['parameters']=={k:adopt['selection'][k] for k in ('release_id','manifest_sha256')}
 manifest=json.loads(wire['manifest_json']);assert pin(wire['manifest_json'].encode())==request['parameters']['manifest_sha256'] and manifest['release_id']==request['parameters']['release_id']
 for name,expected in policy['engine_files'].items():
  member=control/name if name=='controller.py' else control/'tools'/name
  assert pin(public(member))==expected
 sys.path[:0]=[str(control),str(control/'tools')]
 import lifecycle as life
 from controller import Controller,request_digest
 from synergy_linux import read
 c=Controller(root);receipt,sealed=life._sealed_receipt(root)
 assert receipt['role']=='validator' and receipt['package_sha256'] in (old['manifest_sha256'],request['parameters']['manifest_sha256'])
 observed={}
 for name in ('evidence/upgrade-intent.json','evidence/upgrade-completed.json'):
  path=root/name
  observed[name]=public(path,2097152) if path.exists() else None
 intent=json.loads(observed['evidence/upgrade-intent.json']) if observed['evidence/upgrade-intent.json'] else None
 completed=json.loads(observed['evidence/upgrade-completed.json']) if observed['evidence/upgrade-completed.json'] else None
 if intent:
  assert intent['format']=='synergy-software-upgrade-v1' and intent['root']==str(root) and intent['new_package_sha256']==request['parameters']['manifest_sha256']
  assert intent['old_receipt']['package_sha256']==old['manifest_sha256'] and intent['new_files']==manifest['files']
  assert pin(intent['old_manifest_json'].encode())==old['manifest_sha256'] and json.loads(intent['old_manifest_json'])['files']==intent['old_receipt']['package_files']
 exact_complete=bool(not intent and completed and exact_completed(root,dict(ctx,old_manifest_sha256=old['manifest_sha256']),request,receipt,sealed,completed,life,policy))
 key=request_digest(request);audit=[json.loads(row) for row in public(control/'audit.jsonl').splitlines()]
 assert sum(row.get('request_sha256')==key and row.get('operation')=='upgrade' for row in audit)==1
 assert not (control/'grants'/(key+'.json')).exists()
 mismatch=[name for name,expected in manifest['files'].items() if not (root/name).exists() or pin(public(root/name,268435456))!=expected]
 error=None;unknown=[]
 if not mismatch:
  try:
   from conformance import installed
   installed(root,host=life._integration_plan(root) is not None,stage=life._installation_stage(root),pending_upgrade_sha256=request['parameters']['manifest_sha256'] if intent else None)
  except Exception as exc:
   error=str(exc)[:400]
   tb=exc.__traceback__
   while tb:
    if tb.tb_frame.f_code is installed.__code__:
     unknown=tb.tb_frame.f_locals.get('unknown',[])
    tb=tb.tb_next
   assert isinstance(unknown,list) and len(unknown)<=40 and all(isinstance(name,str) for name in unknown)
 def completed_guard():
  if not intent or not intent.get('guard_migration'):return None
  import root_guard as guard
  migration=intent['guard_migration'];new=base64.b64decode(migration['new_unit'],validate=True);old_unit=base64.b64decode(migration['old_unit'],validate=True)
  assert guard.migration_plan(root,policy['host_account'],public(root/'tools/root_guard.py'),json.loads(intent['old_manifest_json'])['files']['tools/root_guard.py'],pin(old_unit),migration)==migration
  new_pin=pin(new);assert policy['root_guard_sha256']==new_pin
  unit,link=guard.paths();assert guard.unit_digest(unit)==new_pin and guard.owned_link(link,unit)
  guard.check_registration(new_pin);guard.verify_runtime(guard.UNIT,new)
  assert not guard.info(guard.SYSTEM/guard.HANDOVER)
  handover=guard.state(guard.HANDOVER);assert handover.get('LoadState')=='not-found' and guard.quiescent(handover)
  state=guard.state(guard.UNIT)
  return {'unit_sha256':new_pin,'state':{name:state.get(name) for name in ('ActiveState','SubState','MainPID','FragmentPath','DropInPaths')},'handover_absent':True}
 guard_complete=None;guard_error=None
 try:guard_complete=completed_guard()
 except Exception as exc:guard_error=str(exc)[:200] or 'Guard plan is not independently verified complete'
 def preservation():
  result={}
  for folder in ('config','keys'):
   for current,dirs,files in os.walk(root/folder,followlinks=False):
    assert len(result)<256
    for name in files:
     path=Path(current)/name;result[path.relative_to(root).as_posix()]=pin(public(path,4194304))
  integration=life._integration_plan(root)
  result['host_integrations']=integration
  result['guard']=completed_guard() if guard_complete else None
  if integration:
   result['units']={name:{key:value.get(key) for key in ('ActiveState','SubState','MainPID','FragmentPath')} for name,value in life._attributed_units(root,integration).items()}
  return result
 preserved=preservation();removed=[]
 if wire['complete']:
  expected={'lib/guest-tools/','lib/guest-tools/bin/','lib/guest-tools/lib/'}
  assert ctx['target']['host']=='62.146.182.209' and ctx['target'].get('port',22)==22 and key=='b704870a1b448e5918189c1ee8e07c17b885d7fbdda7d53acddc25dfab16a89e'
  assert intent and intent['registered'] is True and intent['stage']=='commissioned' and (not intent.get('guard_migration') or guard_complete is not None) and not intent.get('wallet_release')
  assert not mismatch and len(unknown)==3 and set(unknown)==expected
  assert not any(name.startswith('lib/guest-tools/') for name in manifest['files'])
  assert all(any(name.startswith(directory) for name in intent['old_receipt']['package_files']) for directory in ('lib/guest-tools/bin/','lib/guest-tools/lib/'))
  assert {p.name for p in (root/'lib/guest-tools').iterdir()}=={'bin','lib'}
  for name in expected:
   path=root/name;st=path.lstat();assert stat.S_ISDIR(st.st_mode) and not path.is_symlink() and st.st_uid==0 and not st.st_mode&0o022
  assert not list((root/'lib/guest-tools/bin').iterdir()) and not list((root/'lib/guest-tools/lib').iterdir())
  # Native-qualified canonical source supplies only the fixed pruning helper.
  definitions=[node for node in ast.parse(CANONICAL_LIFECYCLE_SOURCE).body if isinstance(node,ast.FunctionDef) and node.name=='prune_obsolete_package_directories']
  assert len(definitions)==1 and not definitions[0].decorator_list
  namespace=dict(life.__dict__);exec(compile(ast.Module(body=definitions,type_ignores=[]),'<canonical-upgrade-pruning>','exec'),namespace)
  # Scope the helper to the two retired guest subtrees; no other directory is eligible.
  old_guest={name:value for name,value in intent['old_receipt']['package_files'].items() if name.startswith('lib/guest-tools/')}
  removed=namespace['prune_obsolete_package_directories'](root,old_guest,manifest['files'])
  assert set(removed)=={name.rstrip('/') for name in expected} and len(removed)==3
  # Existing pending-intent branch verifies exact old/new manifests and resumes;
  # no Controller.authorize, grant creation or new request is dispatched.
  import root_guard as guard
  original_systemctl=guard.systemctl;original_replace=guard.replace_unit
  def read_only_guard_systemctl(*args):
   assert args and args[0]=='show','Guard service mutation refused during already-complete continuation'
   return original_systemctl(*args)
  def deny_guard_replacement(*args,**kwargs):raise AssertionError('Guard file mutation refused during already-complete continuation')
  if guard_complete:
   guard.systemctl=read_only_guard_systemctl;guard.replace_unit=deny_guard_replacement
  try:resumed=life.upgrade(root,root/'tmp/update-master')
  finally:guard.systemctl=original_systemctl;guard.replace_unit=original_replace
  assert resumed['resumed'] is True and resumed['old_package_sha256']==old['manifest_sha256'] and resumed['new_package_sha256']==request['parameters']['manifest_sha256'] and resumed['consensus_started'] is False and resumed['automatic_restart'] is False
  installed(root,host=True,stage='commissioned')
  receipt,sealed=life._sealed_receipt(root);exact_complete=True;error=None;unknown=[]
  completed=json.loads(public(root/'evidence/upgrade-completed.json'))
  assert completed['resumed'] is True and exact_completed(root,dict(ctx,old_manifest_sha256=old['manifest_sha256']),request,receipt,sealed,completed,life,policy)
  assert not (root/'evidence/upgrade-intent.json').exists() and receipt['package_sha256']==request['parameters']['manifest_sha256']
  assert preservation()==preserved
  observed={name:(public(root/name,2097152) if (root/name).exists() else None) for name in observed}

 for name,data in observed.items():
  path=root/name;assert (public(path,2097152) if path.exists() else None)==data
 assert public(control/'policy.json')==policy_bytes
 vpn_observation={}
 try:
  from vpn import _profile_json
  config=_profile_json(root/'vpn/default.json');selector=_profile_json(root/'vpn/active_profile.json')
  from synergy_linux import native
  live=json.loads(native([root/'tools/netbird-client','status','--json'],timeout=8))
  resume={'version':1,'operation':'vpn_resume','parameters':{}};resume_key=request_digest(resume)
  current_audit=[json.loads(row) for row in public(control/'audit.jsonl').splitlines()]
  vpn_observation={'disable_auto_connect':config.get('DisableAutoConnect'),'profile_selector_default':selector.get('name',selector.get('id'))=='default' and selector.get('username','')=='','profile_selector_fields':sorted(selector),'profile_selector_id':selector.get('name',selector.get('id')),'daemon_status':live.get('daemonStatus',live.get('status')),'daemon_version':live.get('daemonVersion'),'cli_version':live.get('cliVersion'),'management_connected':live.get('management',{}).get('connected'),'signal_connected':live.get('signal',{}).get('connected'),'public_key':live.get('publicKey'),'overlay_address':live.get('netbirdIp'),'original_resume_audit_count':sum(row.get('operation')=='vpn_resume' and row.get('request_sha256')==resume_key for row in current_audit),'original_resume_latest_audit_time':max([row.get('time',0) for row in current_audit if row.get('operation')=='vpn_resume' and row.get('request_sha256')==resume_key] or [0]),'original_resume_grant_present':(control/'grants'/(resume_key+'.json')).exists(),'resume_operation_qualified':'vpn_resume' in policy.get('qualified_operations',[])}
 except Exception as exc:vpn_observation={'observation_error':str(exc)[:200]}
 result={'schema':'nodenetwork-upgrade-observation-v1','vpn_observation':vpn_observation,'pending_intent_stage':intent.get('stage') if intent else None,'pending_registered':intent.get('registered') if intent else None,'guard_migration_present':bool(intent and intent.get('guard_migration')),'guard_migration_already_complete_verified':bool(guard_complete),'guard_observation':guard_complete,'guard_observation_error':guard_error,'wallet_release_present':bool(intent and intent.get('wallet_release')),'old_guest_package_members':[name for name in (intent['old_receipt']['package_files'] if intent else {}) if name.startswith('lib/guest-tools/')],'old_guest_feature':json.loads(intent['old_manifest_json']).get('features') if intent else None,'challenge':wire['challenge'],'request_sha256':key,'installed_manifest_sha256':receipt['package_sha256'],'intent_present':bool((root/'evidence/upgrade-intent.json').exists()),'exact_completion':exact_complete,'package_mismatches':mismatch[:40],'conformance_error':error,'undeclared_members':unknown,'removed_empty_directories':removed,'custody_configuration_and_services_preserved':preservation()==preserved,'mutation_performed':bool(removed),'upgrade_completed_verified':bool(exact_complete and not mismatch and error is None)}
 if 'vpn_renewal_unused' in wire:
  assert exact_complete and not intent and not mismatch and error is None and preservation()==preserved
  scope=wire['vpn_renewal_unused'];request_renew={'version':1,'operation':'vpn_reauthorize','parameters':{'reauthorization_sha256':scope}};renew_key=request_digest(request_renew)
  preflight=c.vpn_reauthorize_preflight({'version':1,'operation':'vpn_reauthorize_preflight','parameters':{'challenge':wire['challenge']}})
  assert preflight['challenge']==wire['challenge'] and preflight['node_stopped'] is True and preflight['daemon_status']=='NeedsLogin' and preflight['mutation_performed'] is False
  with life._lifecycle_lock(root):
   service,current,original=c._vpn_resume_scope(starting=True)
   enrollment,binding,identity,attempt=original
   assert service['ActiveState']=='active' and int(service['MainPID'])>0 and not current['connected']
   live=json.loads(__import__('synergy_linux').native([root/'tools/netbird-client','status','--json'],timeout=8))
   assert live.get('daemonStatus')=='NeedsLogin' and live.get('publicKey') in (None,'',preflight['wireguard_public_key'])
   from vpn import _same_profile_identity
   _same_profile_identity(root,identity)
   assert pin(enrollment)==preflight['original_enrollment_sha256'] and pin(binding)==preflight['original_server_binding_sha256'] and json.loads(enrollment)['wireguard_public_key']==preflight['wireguard_public_key']
   for relative in ('evidence/vpn-reauthorization.json','tmp/controller/vpn-reauthorization.json','tmp/controller/authorization/inputs/vpn-reauthorization-binding.json'):
    path=root/relative;assert not path.exists() and not path.is_symlink()
   assert all(name not in policy.get('authorization_files',{}) for name in ('vpn-reauthorization.json','vpn-reauthorization-binding.json'))
   path=control/'grants'/(renew_key+'.json');assert not path.exists() and not path.is_symlink()
   current_audit=[json.loads(row) for row in public(control/'audit.jsonl').splitlines()];assert len(current_audit)<=4096
   for row in current_audit:
    assert set(row)=={'operation','request_sha256','time'} and type(row['time']) is int and 0<=row['time']<=int(time.time())
    assert row['operation'] not in ('vpn_reauthorize','vpn_reauthorize_bind') and row['request_sha256']!=renew_key
   assert public(control/'policy.json')==policy_bytes
   result={'schema':'nodenetwork-vpn-renewal-undispatched-v1','binding':preflight['binding'],'provider_sha256':preflight['provider_sha256'],
    'reauthorization_sha256':scope,'request_sha256':renew_key,'original_enrollment_sha256':preflight['original_enrollment_sha256'],
    'original_server_binding_sha256':preflight['original_server_binding_sha256'],'wireguard_public_key':preflight['wireguard_public_key'],
    'no_record':True,'no_staged_input':True,'no_grant':True,'no_audit':True,'node_stopped':True,'identity_preserved':True,
    'mutation_performed':False,'observed_at':int(time.time()),'challenge':wire['challenge']}
 if wire.get('vpn_resume_failure') is True:
  assert exact_complete and not mismatch and error is None and preservation()==preserved
  service,current,original=c._vpn_resume_scope(starting=True)
  enrollment,binding,identity,attempt=original
  assert service['ActiveState']=='active' and int(service['MainPID'])>0 and not current['connected']
  assert vpn_observation['daemon_status']=='NeedsLogin' and vpn_observation['original_resume_audit_count']==1 and vpn_observation['original_resume_grant_present'] is False
  assert vpn_observation['profile_selector_default'] is True and vpn_observation['disable_auto_connect'] is False
  from vpn import _same_profile_identity
  _same_profile_identity(root,identity)
  assert public(root/'evidence/vpn-enrollment.json')==enrollment and public(root/'evidence/vpn-server-binding.json')==binding
  result={'schema':'nodenetwork-vpn-reauthorization-preflight-v1','challenge':wire['challenge'],'request_sha256':resume_key,
   'resume_consumed':True,'resume_audit_count':1,'resume_grant_present':False,'daemon_status':'NeedsLogin','node_stopped':True,
   'original_enrollment_sha256':pin(enrollment),'original_server_binding_sha256':pin(binding),
   'wireguard_public_key':json.loads(enrollment)['wireguard_public_key'],'binding':c.vpn_provider_binding(attempt['scope_sha256']),
   'provider_sha256':policy['authorization_files']['vpn-provider.json'],'observed_at':int(time.time()),
   'enrollment':json.loads(enrollment),'server_binding':json.loads(binding),'mutation_performed':False}
 print(json.dumps(result,sort_keys=True))
try:main()
except Exception as exc:
 tb=exc.__traceback__;lines=[]
 while tb:
  if tb.tb_frame.f_code.co_name=='main':lines.append(tb.tb_lineno)
  tb=tb.tb_next
 print(json.dumps({'error':'Exact upgrade observation/continuation refused','detail':str(exc)[:200],'failure_lines':lines}));sys.exit(1)
