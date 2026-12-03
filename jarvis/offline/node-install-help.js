// Generated from Jarvis by scripts/export-hub-help.mjs
const packageInfo={"version":"0.4.474"};

// Labels follow the Portal desktop installation review, preflight and VPN enrollment screens.
const prefix = 'NodeNetwork installation help. ';
const steps = [
  [/no (?:connected |available )?peers(?: available| connected| found)?\b|peer count\s*[:=]\s*0\b|waiting for peers/i, 'Record the peer count and local block height at two different times after startup. Verify the selected network and genesis, then compare configured bootstrap peers with the operator-published list for that network. Check peer connection errors and the required peer transport in the host network policy. If all published peers are unavailable, ask the operator for network status before changing the installation.', 'Node waiting for peers'],
  [/incompatible genesis block|genesis (?:block |hash )?mismatch|stored genesis (?:block |hash )?(?:differs|does not match)/i, 'Compare the stored genesis hash and the requested genesis hash with the signed genesis for the intended network. Check the service configuration and mounted data directory. Preserve the existing database. If this is a different network, use a separate data directory and its verified genesis before starting the node.', 'Node genesis mismatch'],
  [/incompatible (?:database|schema) version|unsupported database (?:format|version)|database (?:schema|version) (?:is )?(?:too new|too old|incompatible)|schema version mismatch/i, 'Record the running node release, the last release that opened this data directory, and the database versions shown in the error. Verify that this is the intended network and directory. Check the release migration instructions with the operator and confirm a restorable backup before any migration or rollback. Preserve the existing database while identifying a supported upgrade path.', 'Node database version mismatch'],
  [/database is locked|data directory (?:is |already )?(?:locked|in use)|lock hold by current process|lock[^\n]{0,120}\/LOCK: resource temporarily unavailable/i, 'Check which node service, container or installer is using the configured data directory. On Linux, inspect the service status and use lsof on the reported lock file to identify a local holder. Keep the lock file and node data intact. Coordinate a clean shutdown with the operator if a duplicate instance owns the directory, then retry startup once.', 'Node database lock contention'],
  [/203\/EXEC\b|failed at step EXEC spawning/i, 'Inspect the unit’s effective ExecStart with systemctl cat UNIT, replacing UNIT with the service name. Verify that the executable and its interpreter exist on the selected host and that the service account can traverse the path and execute the file. Compare the path with the installed release.', 'Service executable could not start'],
  [/200\/CHDIR\b|failed at step CHDIR/i, 'Inspect WorkingDirectory in the effective service unit. Check that the directory exists on the selected host, its mount is ready, and the service account can traverse it before starting the unit.', 'Service working directory unavailable'],
  [/217\/USER\b|failed at step USER/i, 'Inspect the effective User and DynamicUser settings in the service unit. For a static service user, verify that the account resolves on the selected host. Inspect the journal for the credential setup failure before changing the account configuration.', 'Service user setup failed'],
  [/start-limit-hit|start request repeated too quickly/i, 'The service reached its restart limit. Read journalctl -u UNIT -b, replacing UNIT with the service name. Find the first failure before the repeated restart messages and paste that error here. After correcting its cause, the operator can clear the failed state and start the service once to verify recovery.', 'Service restart limit reached'],
  [/\b(?:ENOMEM|OOMKilled)\b|cannot allocate memory|out of memory/i, 'Check the node service or container memory limit, peak usage and available host memory at the time of failure. Compare these with the release requirements. If the process was killed, confirm the reason in the service or host logs before changing limits or restarting.', 'Memory allocation or exhaustion'],
  [/\bENFILE\b|too many open files in system/i, 'Ask the host operator to check system-wide open file usage at the time of failure and identify which services account for the increase. Compare the observed usage with host capacity before retrying the node.', 'System-wide open file limit'],
  [/\bEMFILE\b|too many open files/i, 'Check the effective open file limit and open descriptor count for the node service process. Compare the count during startup and normal operation. If it continues to rise, capture those observations for the operator before adjusting the service limit.', 'Process open file limit'],
  [/\bETXTBSY\b|text file busy/i, 'Identify the executable path and the operation that failed. During an update, check whether the node is still running that executable or another process is writing the replacement. Ask the operator to complete the release’s coordinated stop or staging step, verify the replacement against the release inventory, then retry startup and inspect the service log.', 'Node executable is busy'],
  [/\bEBUSY\b|device or resource busy/i, 'Identify the path and operation that failed. Check whether the target is a mount point or is in use by a node service, installer, or another process. Ask the operator to release it through the supported maintenance procedure and verify that the path is available before retrying.', 'Installation path or device is busy'],
  [/\bEXDEV\b|(?:invalid|improper) cross-device link|cross-device (?:link|rename)/i, 'Check the source and destination of the failed rename. On Linux, run findmnt -T for each parent directory in the installer’s mount namespace. A rename can fail across mount points even on the same disk. If the installer supports a staging directory, select one on the destination mount, verify the existing installation is intact, and retry the installation step.', 'Installation rename crosses mounts'],
  [/\bEIO\b|input\/output error/i, 'Identify the path and operation that failed. On Linux, use findmnt -T PATH to identify the backing mount and journalctl -k -b to check for device or filesystem errors near the failure time. For a network mount, check its service health with the storage operator. Confirm the affected volume is healthy before retrying installation.', 'Storage input/output failure'],
  [/\bEROFS\b|read.only file system/i, 'Check whether the configured data, log or extraction directory is on a read-only mount. Confirm the intended writable location for this release with the host operator. If the mount unexpectedly became read-only, ask the operator to check storage health before retrying.', 'Read-only installation volume'],
  [/\bEACCES\b|permission denied.*(?:open|mkdir|unlink|rename)|(?:open|mkdir|unlink|rename).*permission denied/i, 'Identify the account running the installer or node service and the file operation that failed. Check ownership, directory traversal and the required read or write permission on that path. Have the host operator correct access for that account and retry the failed check.', 'Service account filesystem access'],
  [/error while loading shared libraries|cannot open shared object file|dyld[^\n]*library not loaded|library not loaded:\s*[@/]/i, 'The runtime loader could not load a required library. Read the library name in the loader error and compare it with the dependencies shipped or required by this release for the target OS and CPU. Check the library search paths available to the service account. After restoring the supported dependency, retry startup and check the service log.', 'Required runtime library unavailable'],
  [/no such file or directory|\bENOENT\b/i, 'Check the path reported by the installer or service against the selected release inventory and service configuration. Verify that its parent directories and any required mounts are present. For an executable that exists, also check the interpreter path required by the executable or its script header.', 'Required path unavailable'],
  [/exec format error|bad cpu type in executable|wrong ELF class|incompatible architecture/i, 'Check the OS and CPU architecture on the host that launches the node. Compare them with the release target, including 32-bit or 64-bit requirements. If they differ, select the matching release. If they match, verify the executable against the release inventory before retrying.', 'Executable format or architecture mismatch'],
  [/GLIBC(?:XX)?_[0-9.]+[^\n]{0,80}not found/i, 'The loader reports a missing runtime symbol version. Compare the release’s documented Linux runtime requirements with the libraries available to the node service on the target host. Use a compatible release or supported host environment, then repeat startup.', 'Linux runtime version mismatch'],
  [/ERR_TLS_CERT_ALTNAME_INVALID|certificate.*(?:hostname mismatch|not valid for)|hostname.*does not match.*certificate/i, 'Compare the configured endpoint hostname with the names on the certificate presented to the installing host. Have the service operator verify the intended endpoint and certificate before retrying.', 'Certificate hostname mismatch'],
  [/CERT_HAS_EXPIRED|CERT_NOT_YET_VALID|certificate (?:has expired|is not yet valid|has expired or is not yet valid)/i, 'Check the installing host’s UTC clock against the certificate validity dates. If the clock is accurate, have the endpoint operator verify the validity dates of the full certificate chain and renew or replace the affected certificate.', 'Certificate validity period'],
  [/UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT_LOCALLY|SELF_SIGNED_CERT_IN_CHAIN|certificate signed by unknown authority|unable to get local issuer certificate/i, 'Ask the endpoint operator to verify the served certificate chain. Check that the installing service uses the intended trust store. For a private authority, confirm the expected CA with the operator through the approved enrollment channel before updating trust.', 'Certificate issuer trust'],

  [/\b(?:ENOTFOUND|EAI_AGAIN)\b|could not resolve host|temporary failure in name resolution/i, 'Check the hostname in the installation draft against the intended service endpoint. From the host making the request, confirm that its configured DNS resolver can resolve that name, including over the enrolled VPN if required. Retry the connection check after resolution succeeds.', 'Endpoint name resolution'],
  [/\bEADDRNOTAVAIL\b|cannot assign requested address|can't assign requested address/i, 'Compare the configured local bind address with the addresses assigned to the node host or container. If it belongs to the enrolled VPN interface, verify that the interface is up and has that address before starting the node. Retry the bind check after the intended address is available.', 'Local bind address unavailable'],
  [/\b(?:ENETUNREACH|EHOSTUNREACH)\b|network is unreachable|no route to host/i, 'Check the destination address and the route selected from the host or container running the installer. For a private controller, verify VPN enrollment, interface status and the route to the controller subnet. Ask the network operator to check reachability and filtering if the expected route is present.', 'Network route or host unreachable'],
  [/\bECONNREFUSED\b|connection refused/i, 'Verify the configured hostname and port against the selected endpoint. Ask the service operator to confirm that the intended service is running and listening on that interface and port, then repeat the connection check.', 'Endpoint connection refused'],
  [/\bECONNRESET\b|connection reset by peer|socket hang[ -]?up/i, 'The connection closed unexpectedly. If you submitted an installation or enrollment request, look up that request in the controller journal using its request ID or the host and submission time. If it was accepted, follow its recorded status. If the outcome is unclear, ask the controller operator to reconcile it before resubmitting. For a read-only check, verify controller availability and the VPN connection, then repeat the check.', 'Controller connection reset'],
  [/\bETIMEDOUT\b|connection timed out|connect timeout/i, 'Check reachability from the host making the request to the configured endpoint and port. Verify the expected VPN route and network policy with the operator. If an installation or enrollment request had already been submitted, check its controller record before retrying.', 'Endpoint connection timeout'],
  [/system limit for number of file watchers reached|(?:ENOSPC|no space left on device).*\b(?:watch|inotify)\b|\binotify\b.*(?:ENOSPC|no space left on device)/i, 'Check the Linux host’s inotify watch limit for the service user and identify other processes under that user watching the same installation tree. Review duplicated watchers and unnecessary watched directories with the operator, then restart the affected watcher and verify that it observes file changes.', 'Filesystem watcher limit'],
  [/\bEDQUOT\b|disk quota exceeded/i, 'Check the service account’s block and file-count quotas on the target filesystem, including its project or group quota. Identify which limit was reached and ask the operator to make capacity available for this installation before retrying.', 'Filesystem quota exceeded'],
  [/no space left on device|\bENOSPC\b|insufficient disk space/i, 'Check available bytes and free inodes on the filesystems holding the installation directory and temporary extraction directory. On Linux, compare df -h and df -i for both paths, and check the service account quota. Compare them with the release requirements, then rerun the host capacity check after space is available.', 'Host storage capacity'],
  [/address already in use|\bEADDRINUSE\b|port \d+ (?:is )?already in use/i, 'Check which process owns the reported port on the selected host. Compare it with the intended node service and the configured port in the installation draft. Confirm the intended service with the operator before changing the configuration, then repeat the port check.', 'Host port conflict'],
  [/clock skew|clock (?:is )?(?:out of sync|unsynchroni[sz]ed)|time sync(?:hronization)? failed/i, 'Compare the selected host’s UTC time with its configured time source and check whether the time synchronization service is healthy. Once synchronized, repeat the controller clock check for that host.', 'Host clock synchronization'],
  [/host selection deferred/i, 'Open target settings, select the intended host and complete enrollment. Return to installation preflight and inspect that target’s controller access.', 'Host selection deferred'],
  [/draft references incomplete/i, 'Enter the release ID and manifest digest for the intended release in the draft. Compare both with the inspected master folder before running preflight.', 'Incomplete release references'],
  [/references differ|inspected release or digest differs/i, 'Compare the release ID and manifest digest in the draft with the inspected master. Confirm the intended release, correct the draft or select its matching folder, then repeat the comparison.', 'Release references differ'],
  [/waiting for controller/i, 'A preflight request for the current draft is pending. Wait for its result. If it stays pending, check the selected controller connection and whether the operator sees that request before retrying.', 'Pending controller preflight'],
  [/check unsuccessful/i, 'Review the selected controller connection, approved release ID and manifest digest. Once those match the intended target and package, rerun installation preflight.', 'Unsuccessful controller preflight'],
  [/required host checks/i, 'Check host capacity, clock synchronization, required ports, enrollment and release policy with the qualified controller. Which of those checks is still unverified?', 'Unverified host checks'],
  [/vpn enrollment outcome is uncertain/i, 'Check the previous enrollment with the VPN operator before submitting another request. Does the operator see an enrollment for the selected host?', 'Uncertain VPN enrollment'],
  [/outcome is uncertain|journal blocks|receipt.*(?:mismatch|different|missing)/i, 'Check the saved installation receipt and controller record for the selected host, validator identity and manifest digest. An uncertain result can mean the controller already acted. Reconcile that record before retrying installation.', 'Unreconciled installation receipt'],
  [/draft changed|saved review changed|differs from the saved review/i, 'Close the installation review. Verify the node name, network and host in the current draft, then reopen the review for those exact fields. Rerun preflight if the changed draft shows “Not run”.', 'Changed installation draft'],
  [/permission changed|target, recovery state|target scope/i, 'Recheck the selected controller, host and current permission. Open a fresh review after the target and permission are correct. Which target is selected in Portal?', 'Changed controller permission or target'],
  [/declaration_missing|no supported APQE provider declaration/i, 'The selected manifest lacks the APQE provider declaration Portal expects. Check the release ID and ask the package maintainer for the manifest and provider bundle shipped together for that release.', 'Missing APQE declaration'],
  [/declaration_invalid|does not describe the supported portable candidate profile/i, 'The manifest declares an unsupported APQE profile. Confirm which portable candidate profile your Portal version accepts and select the matching release package.', 'Unsupported APQE profile'],
  [/report_digest|provider report digest differs/i, 'The provider report does not match its recorded file digest. Obtain the complete release package again and repeat inspection with the report and manifest from the same release.', 'Provider report digest mismatch'],
  [/report_unavailable|provider report exceeds the local review limit/i, 'Portal could not inspect the full provider report within its size limit. Give the package maintainer the release ID and this status so they can supply a supported report.', 'Provider report size limit'],
  [/report_invalid|eight required portable candidate libraries/i, 'The APQE build report must describe all eight required portable candidate libraries. Ask the maintainer to check the build report for this release, then inspect the corrected package.', 'Incomplete provider build report'],
  [/libraries_mismatch|library names or digests differ/i, 'Compare the APQE build report with the verified inventory for the same release. The library names and digests must match. Obtain the matching bundle and repeat local inspection.', 'Library inventory mismatch'],
  [/APQE candidate check unavailable/i, 'What reason appears after “APQE candidate check unavailable”? Paste the detail about the manifest, report or libraries so I can identify the failed check.', 'APQE candidate check unavailable'],
  [/unsupported compression method|unsupported zip compression|need PK compat\. v[0-9.]+.*can do v[0-9.]+/i, 'The extractor reports that it cannot read this archive method or ZIP version. Compare the package digest with the release manifest, then check the extractor and version specified for this release. With a verified package, use a compatible extractor in a fresh staging directory and repeat inventory inspection before starting the node.', 'Extractor lacks archive format support'],
  [/\b(?:tar|unzip|bsdtar)\b[^\n]{0,250}\b(?:file already exists|file exists|cannot overwrite)\b/i, 'The extractor found an existing entry at the destination. Check whether the selected staging directory contains an earlier extraction or an active installation. Use a new empty staging directory for this release and repeat package inspection there. Preserve existing node data and configuration.', 'Package extraction destination conflict'],
  [/\b(?:gzip|unzip|bzip2|xz)\b[^\n]{0,200}\b(?:crc error|bad crc|data integrity error|compressed data is corrupt)\b/i, 'The archive failed its internal integrity check. Compare the downloaded package digest with the published digest for this release. If they differ, download a fresh copy. If they match and the integrity check still fails, give the release ID and error to the package maintainer before installing.', 'Release archive integrity check failed'],
  [/\b(?:gzip|tar|xz|bzip2|unzip)\b[^\n]{0,160}(?:unknown compression format|unrecognized archive format|not in gzip format|file format not recognized|does not look like a tar archive)/i, 'The extraction tool did not recognize the file format. Check the file type locally and compare it with the release format. A download can contain a sign-in page or error response even when its filename looks correct. Obtain the intended release artifact and verify its published digest before using the matching extraction tool.', 'Release archive format not recognized'],
  [/\b(?:gzip|tar|xz|bzip2|unzip)\b[^\n]{0,160}(?:unexpected (?:end of (?:file|input)|EOF)|compressed data is truncated|end-of-central-directory signature not found)|end-of-central-directory signature not found/i, 'Extraction stopped before the release package could be inspected. Compare the downloaded file size and digest with the published release values, and confirm the archive format and any required parts. Obtain the complete matching package, extract it into a fresh directory and repeat inventory inspection.', 'Incomplete or unreadable release archive'],
  [/\bchecksum mismatch:\s*[a-f0-9]{64}\s*!=\s*[a-f0-9]{64}\b/i, 'The support-binary installer rejected the staged file before installation. Its first SHA-256 value is the observed digest; the second is the expected digest. Obtain a clean copy of the intended release artifact and verify its digest against the approved release record. Keep the approved digest unchanged. Once it matches, retry the same installation and compare the installed version and SHA-256 output with that record.', 'Support binary checksum mismatch'],
  [/(?:master|package) file digest mismatch/i, 'Native package verification rejected bytes that differ from the approved master. Obtain a clean copy of the same release from its approved source, verify the files against the pinned manifest, and repeat the local preflight. Keep the approved release ID and manifest digest unchanged. Installation and activation require separate approval after preflight.', 'Native master file digest mismatch'],
  [/master was truncated during upload|master changed during upload/i, 'The input changed after local review while the installer streamed the package. Ask the operator to reconcile the target attempt before sending another request. Then obtain the clean approved package, keep the manifest digest unchanged and repeat local preflight.', 'Native master changed during upload'],
  [/master inventory is incomplete|master contains an undeclared file|incomplete package inventory|undeclared package file/i, 'Native preflight found missing or undeclared entries in the staged master. Extract a fresh copy of the approved release into an empty staging directory and compare its inventory with the pinned manifest. Rerun local preflight before requesting installation.', 'Native master inventory mismatch'],
  [/selected package does not match the reviewed release and manifest pin|no independent native approval/i, 'Confirm the release ID and manifest digest with the operator who owns the approved package. A self-declared manifest or freshly calculated digest cannot replace that approval. Select the independently approved master and repeat preflight.', 'Native release approval mismatch'],
  [/digest_mismatch|sha-256 differs from the manifest/i, 'The file contents differ from the release manifest. Obtain a fresh package for the selected release and repeat local inventory inspection.', 'Package file checksum mismatch'],
  [/inventory_mismatch|files in the folder differ|invalid_inventory|unsupported inventory paths/i, 'Check the selected release folder for missing or added files and verify that the manifest declares supported paths and SHA-256 values. Inspect a clean copy of the release package.', 'Invalid or mismatched package inventory'],
  [/hard-linked master member refused/i, 'Native preflight found a staged file sharing its inode with another path. Obtain a fresh copy of the same approved release and extract it into an empty staging directory. Verify the member is a regular file with one link and keep the approved release ID and manifest digest unchanged before retrying preflight.', 'Native master hard link refused'],
  [/master symlinks and special files are forbidden/i, 'Native preflight requires the staged master to contain only regular files and directories. Obtain a clean copy of the same approved release in a fresh staging directory. Check the inventory and approved manifest, then retry preflight with the same release ID and digest.', 'Native master symbolic link or special file refused'],
  [/selected public input (?:is not a bounded regular file|exceeds its bound|is inaccessible)/i, 'Check which selected input failed. The manifest must be a readable regular package.json file up to 1 MB, and the administrative SSH public key must be a readable regular file up to 16 KiB. Verify the manifest against the approved release. Select the operator-approved public key file directly and keep private keys out of chat.', 'Native manifest or public key file unavailable'],
  [/select one administrative ed25519 ssh public key/i, 'Select the operator-approved Ed25519 SSH public key file containing one public key. If asked to compare fingerprints, run ssh-keygen -lf against the public file locally and compare its fingerprint with the operator. Keep the private key and authorization options out of chat.', 'Native administrative public key format refused'],
  [/unsafe_member|unsafe path, link or special file/i, 'The package includes a path, link or special file the inspector cannot verify. Select a clean release package and repeat inspection.', 'Unsafe package member'],
  [/folder changed during inspection/i, 'Inspect a stable copy after extraction or synchronization finishes.', 'Package changed during inspection'],
  [/permission required|allow nodenetwork inspection/i, 'Open Security & permissions and review NodeNetwork inspection access. After granting the intended inspection permission, select the enrolled target and reopen preflight.', 'Inspection permission required'],
  [/unsupported report|compatible controller/i, 'The controller returned a preflight report Portal could not validate. Check controller and Portal release compatibility, then run a new preflight for the current draft.', 'Unsupported controller report'],
  [/genesis authority|signed genesis/i, 'Verify the signed Genesis and its authority for the selected network before commissioning. A verified package inventory alone does not establish Genesis authority.', 'Genesis authority verification'],
  [/activation authorization/i, 'Activation requires a separate authorized lifecycle review. Check with the operator responsible for activation on the selected network.', 'Activation authorization'],
  [/vpn|enroll/i, 'Check whether the selected controller reports both a registered VPN service and staged enrollment input. Once both are present, refresh the VPN status and open a fresh enrollment review. Which requirement is missing?', 'VPN enrollment prerequisites'],
  [/preflight|check unsuccessful|unverified|not authorized/i, 'Open installation preflight for the current draft. Check “Staged package inventory” and “Host network policy” first. Genesis authority, activation authorization and required host checks have separate results. Which row is blocking you, and what does it say?', 'Installation preflight checks']
];

export const installationSupportUrl = 'https://synergy-network.io/about/contact';
const supportReference = label => 'NN-'+label.toUpperCase().replace(/[^A-Z0-9]+/g,'-').replace(/-$/,'');

const summaryTitle = 'NodeNetwork installation support summary';

const newCase = 'Started a new installation case. Paste the installation status or error for this host.';

function installationBody(reply) {
  if (reply?.startsWith(prefix)) return reply.slice(prefix.length);
  if (reply?.startsWith(summaryTitle+'\n')) return reply.slice(summaryTitle.length+1);
  return null;
}

function issueLine([,advice,label]) {
  return '• '+label+' — '+advice;
}

// These conversational topics also appear during normal installation progress.
const logTopics = new Set(['VPN enrollment prerequisites','Installation preflight checks',
  'Genesis authority verification','Activation authorization','Unverified host checks']);
const problemStatus = /\b(?:failed|failure|missing|blocked|denied|unverified|unavailable|unsuccessful|incomplete|invalid)\b|not authorized/i;

function installationSteps(detail,logLine=false) {
  const match = steps.find(([pattern,,label])=>{
    if (logLine && logTopics.has(label) && !problemStatus.test(detail)) return false;
    return pattern.test(detail) || label.toLowerCase()===detail.trim().toLowerCase();
  });
  const matches = match ? [match] : [];
  // systemd appends the OS error after the path on a failed startup step.
  const cause = /failed at step (?:EXEC|CHDIR|USER)\b[^\n]*?:\s*(.+)$/i.exec(detail)?.[1];
  if (cause) {
    const underlying = steps.find(([pattern]) => pattern.test(cause));
    if (underlying && underlying !== match) matches.push(underlying);
  }
  return matches;
}

export function installationLogFindings(content) {
  const findings = new Map();
  const lines = content.split(/\r\n|[\r\n]/);
  for (const [index,line] of lines.entries()) {
    if (!line.trim()) continue;
    for (const step of installationSteps(line,true)) {
      const existing = findings.get(step);
      if (existing) {
        existing.count++;
        existing.lastLine = index+1;
      } else {
        findings.set(step,{line:index+1,lastLine:index+1,count:1,label:step[2],advice:step[1]});
      }
    }
  }
  return [...findings.values()];
}

const openHeading = 'Open checks in this case:';
const repairHeading = 'Repairs reported in this case:';

export function installationHandoffLines(text) {
  const openOnly = text?.startsWith(prefix+openHeading+'\n');
  const repairsOnly = text?.startsWith(prefix+repairHeading+'\n');
  if (!openOnly && !repairsOnly && !text?.startsWith(summaryTitle+'\n')) return [];
  const lines = text.split('\n');
  const findings = lines.filter(line=>steps.some(step=>(!repairsOnly && line===issueLine(step)) || (!openOnly && line==='Reported resolved: '+step[2])));
  return [...new Set(findings)];
}

function findingCounts(findings) {
  const resolved = findings.filter(line => line.startsWith('Reported resolved: ')).length;
  return 'Open checks: '+(findings.length-resolved)+'. Reported resolved: '+resolved+'.';
}

export function exportInstallationHandoff(text,excluded=[]) {
  const available = installationHandoffLines(text);
  const findings = available.filter(line=>!excluded.includes(line));
  if (!findings.length) return null;
  let heading = summaryTitle;
  if (text.startsWith(prefix+openHeading)) heading += ' — open checks only';
  if (text.startsWith(prefix+repairHeading)) heading += ' — reported repairs only';
  const scope = findings.length < available.length ? ['Selected findings only.'] : [];
  const references = findings.map(line=>{
    const step=steps.find(candidate=>line===issueLine(candidate) || line==='Reported resolved: '+candidate[2]);
    return supportReference(step[2]);
  });
  return [heading,...scope,'Prepared with Jarvis '+packageInfo.version+'.',findingCounts(findings),'',...findings,'','Support references: '+references.join(', '),
    'Look up a reference by pasting it into Jarvis. Contact Synergy support: '+installationSupportUrl,
    'Keep wallet recovery phrases, private signing keys and enrollment tokens out of the report.','Add the Portal version, package release ID and operating system before sharing.',''].join('\n');
}

export function installationLogReply(text, history) {
  if (!/^node[\s-]*network\s+(?:installation|operator handoff|preflight)\b[^\n]*\n/i.test(text.trim())) return null;
  return nodeInstallHelp(text, history, true);
}

export function nodeInstallHelp(text, history = [], logLines = false) {
  const ref=/^(?:look up )?(NN-[A-Z0-9-]+)[.!?]?$/i.exec(text.trim());
  if (ref) {
    const issue=steps.find(([, ,label])=>supportReference(label)===ref[1].toUpperCase());
    return issue ? prefix+issue[2]+' ('+supportReference(issue[2])+')\n'+issue[1] :
      prefix+'This support reference was not found in Jarvis '+packageInfo.version+'. Check the reference and Jarvis version in the original handoff.';
  }
  const named = /\bnode[\s-]*network\b/i.test(text);
  const contextual = installationBody(history.at(-1)?.text) !== null;
  if (!named && !contextual) return null;
  if (/^(?:start |open )?(?:a )?new (?:nodenetwork )?installation case[.!]?$/i.test(text.trim())) return prefix+newCase;
  const updates = new Map();
  // A single update can report a repair and a different outstanding error.
  const clauses = text.split(/\r?\n|,?\s+but\s+/i);
  for (const line of clauses) {
    const report = line.trim();
    const resolved = /^(?:fixed|resolved):\s*(.+)$/i.exec(report)
      ?? /^(?:i|we) (?:fixed|resolved) (?:the )?([^?!.]+)[.!]?$/i.exec(report)
      ?? /^(?:the )?([^?!.]+?) (?:is|was) (?:now )?(?:fixed|resolved)[.!]?$/i.exec(report);
    const detail = resolved ? resolved[1] : line;
    for (const step of installationSteps(detail, logLines && !resolved)) updates.set(step,Boolean(resolved));
  }
  if (logLines && !updates.size && /^node[\s-]*network\s+(?:installation|preflight)\s*:?[ \t]*\r?\n/i.test(text.trim())) {
    return prefix+'I could not identify a known failure in these log lines. Which installation step stopped? Include the first error line, the operating system and the package release. Omit credentials and enrollment tokens.';
  }
  const resolvedLine = step=>'Reported resolved: '+step[2];
  const openOnly = /^(?:what(?:'s| is) still open|(?:which|what) (?:checks|issues) (?:remain|are (?:still )?(?:open|unresolved))|(?:show|list) (?:the )?(?:open|remaining) (?:issues|checks))(?: (?:for|in) (?:this case|nodenetwork))?[?.!]?$/i.test(text.trim());
  const resolvedOnly = /^(?:what (?:did (?:we|i) (?:fix|resolve)|(?:is|was) resolved)|(?:show|list) (?:the )?(?:resolved|fixed) (?:issues|checks))(?: (?:in|for) this case)?[?.!]?$/i.test(text.trim());
  if (openOnly || resolvedOnly || /\b(?:support summary|support report|operator handoff)\b/i.test(text)) {
    const issues = new Map([...updates].reverse());
    for (const turn of history.slice().reverse()) {
      const body = installationBody(turn.text);
      if (body === null || body === newCase) break;
      for (const line of body.split('\n').reverse()) {
        const match = steps.find(step=>line===step[1] || line===issueLine(step) || line===resolvedLine(step));
        if (match && !issues.has(match)) issues.set(match,line===resolvedLine(match));
      }
    }
    if (resolvedOnly) {
      const repairs = [...issues].reverse().filter(([,fixed])=>fixed);
      return repairs.length ? prefix+repairHeading+'\n'+repairs.map(([step])=>resolvedLine(step)).join('\n')
        : prefix+'No checks are currently marked resolved in this case.';
    }
    if (openOnly) {
      if (!issues.size) return prefix+'No installation checks have been reported in this case. Paste the status or error to begin.';
      const pending = [...issues].reverse().filter(([,fixed])=>!fixed);
      return pending.length ? prefix+openHeading+'\n'+pending.map(([step])=>issueLine(step)).join('\n') : prefix+'All reported checks in this case have been marked resolved.';
    }
    if (!issues.size) return prefix+'Describe the installation status or error first, then ask for a support summary.';
    const findings = [...issues].reverse().map(([step,fixed])=>fixed ? resolvedLine(step) : issueLine(step));
    return [summaryTitle, findingCounts(findings), 'Reported checks and suggested follow-up:', ...findings,
      'Operator review requested. Add the Portal version, package release ID and operating system before sharing. For another host, say “start a new installation case”.'].join('\n');
  }
  if (updates.size>1 || [...updates.values()].includes(true)) {
    return prefix+'Reported installation checks:\n'+[...updates].map(([step,fixed])=>fixed ? resolvedLine(step) : issueLine(step)).join('\n');
  }
  const matches = updates.keys();
  const [step] = matches;
  if (!(named && (step || /install|setup|set up|troubleshoot/i.test(text))) && !(contextual && step)) return null;
  return prefix + (step?.[1] ?? 'Which step stopped: host selection, VPN enrollment, installation review, preflight, or waiting for a receipt? Include your operating system and the exact status or error line. Leave out credentials and enrollment tokens. Mark a check with “Resolved: ERROR_CODE” after fixing it. Ask “What is still open?” to review remaining checks. Ask for a support summary when you need to involve an operator.');
}
