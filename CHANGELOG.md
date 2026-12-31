# Changelog

Release notes. The detailed defect-by-defect history lives in [HISTORY.md](HISTORY.md).

## 1.2.1 - fixes: fleet settings, unused disks, "unknown" instead of "none"

Fixes only, no new collectors. **Update if you use 1.2.0 for fleet scans or for Hyper-V cleanup.**

**Check work already done with 1.2.0:**

- A fleet scan ran as Fast with default settings, whatever was chosen. Repeat the ones meant to be Deep, or meant for another project type or compliance lens.
- A disk file reported as not attached to any VM may be in use (a parent disk, a checkpoint, or a VM on another cluster node). Check it before deleting it.
- Read client-facing files again before relying on them: some could name the server.

### Fixed
- **Fleet:** Mode, project type, compliance lens, time limit and `-EnableWinRmIfUnreachable` now reach every target. A failed or partial target is no longer shown as succeeded, results are confirmed copied before anything is removed from the target, and the WinRM bootstrap puts back exactly the settings it changed.
- **Hyper-V:** parent disks and checkpoint disks count as in use. On cluster nodes, network VM folders and unreadable disk chains the leftover-disk check is skipped, and the report says so.
- **Unknown is not none:** when Hyper-V, file shares, IIS, printers, Exchange, DHCP, scheduled tasks or certificates cannot be read, the check fails or reports Unknown. It no longer returns an empty list. Role usage, decommission readiness, run comparison and the fleet rollup follow the same rule.
- **Client-facing files:** server names, IP addresses and collected values are kept out. A question reaches a client only when its rule marks it as fixed text. Share and printer names still appear.
- **Compare-DiscoveryRuns:** `-OutputPath` is respected, and a check that did not run is no longer shown as "everything removed".
- **Output:** a file that could not be written is reported as a limitation instead of being skipped silently.
- **Ninja and delivery scripts:** error messages no longer repeat parameter values or upload URLs, which can hold credentials.
- **Install-LegacyPrerequisites:** the installer must be signed by Microsoft itself, not by a name that merely contains it.
- **Services and tasks:** a fleet run no longer lists its own temporary task.

### Changed exit codes
- `Discover-WindowsServer.ps1` ends with 2 when the run finished but part of its output is missing.
- `tools\Invoke-FleetDiscovery.ps1` ends with 1 when any target did not succeed.

### Not tested on real systems
Exchange 2013-2019, Exchange DAG and Edge servers, a Hyper-V host that cannot list its VMs, and a live NinjaOne tenant.

## 1.2.0 - role usage detection

Answers "is this installed role actually used?" from existing events, logs and counters. Read-only;
logs show use and never prove absence, so there is no "unused" verdict: `Active`, `Light/Occasional`,
`No activity in window`, `Unknown`.

- **RoleUsage** synthesis module: one row per installed role (Evidence, source, last activity, window, confidence), plus a client-safe `RoleUsageSummary`. Rules `RULE-USAGE-001/002`.
- **Evidence added:** ADCS issued certificates (365 days), DHCP lease audit log, IIS site logs (also used for WSUS), DNS query counters, NPS 6272/6273 (checks auditing is on), SQL remote clients, RDS session events, DC Kerberos TGT (4768), Hyper-V VM state, shares and SMTP from existing data.
- **Client report:** "How much each installed role appears to be used" table in plain language.
- **Fixes found live:** IIS logs locked by the running site are now read with shared access; a DC whose AD DS feature is InstallPending is still detected.
- **Limits:** Print is `Unknown` where the PrintService operational log is disabled (it is off by default; the toolkit never enables logging). SQL and file shares are point-in-time only, so a quiet moment gives `Unknown`, not "no activity".

## 1.1.0 - migration scoping

Read-only discovery for MSP migration, consolidation and decommission projects, built into the
existing collectors, reports, CLI, GUI and fleet rollup. Full guide:
[docs/MIGRATION-SCOPING.md](docs/MIGRATION-SCOPING.md).

### New collectors
- **ExchangeSmtp** - Exchange version/support, roles, services, receive/send connectors (with
  anonymous-relay detection), accepted/remote domains, hybrid, certificates, queues, log settings,
  Exchange IIS apps and shares. Summarises EXISTING message-tracking and SMTP receive protocol logs
  (and IIS SMTP service logs) into correlated relay clients, and states the evidence condition
  (logging disabled, logs unavailable/aged out, permission failure, cmdlets unavailable). Never
  enables logging and never reports SMTP as unused.
- **ApplicationStacks** - config-driven (`config\application-stacks.json`) server/client/driver/
  DSN/service/task/share/SQL/IIS/process evidence with per-record evidence IDs and confidence.
  Ships Sage 300 Construction and Real Estate and Actian Zen / Pervasive PSQL definitions.
- **WorkloadProfile** - per-server resources and workload footprint for target-capacity comparison.
- **HypervisorInventory** - imports a VMware/RMM VM inventory (CSV/JSON) without any hypervisor
  credential; free-text columns are dropped; VM-count conflicts between sources are reported.

### Extended collectors
- **SQL** - SQL services (engine/agent/browser/full-text/VSS writer/SSIS/SSRS/SSAS), installed
  components, ports and dynamic ports, cluster flag, patch/product level, version support dates,
  service identity type, evidence-based instance classification, per-instance connection status,
  database file locations, server-level readiness summary, ODBC drivers (32/64-bit) and richer
  system DSNs (credential attributes dropped; bitness duplicates, file paths, local-server and
  application hints, driver presence). Per-user DSNs gained the same fields.
- **IIS** - binding IP/port/host header, certificate store, SNI flags, site id/auto-start/state,
  path checks (missing, UNC, outside web roots), app-pool state/auto-start/LocalSystem flag,
  per-site authentication modes; appcmd fallback now maps sites, apps and vdirs to paths and pools.
- **FileShares** - share migration flags, root NTFS ACL shape, SMB sessions (user names withheld by
  default), open-file activity, Azure File Sync indicators, DFS replicated folders, and a streaming
  deep scan with oldest/newest write, long paths, access-denied, reparse/offline counts, duration
  and Complete/DepthLimited/Incomplete status.
- **PrintServer** - port host/number/protocol, SNMP enabled (never the community), driver INF/type,
  print processor, direct-IP/MFP/universal/legacy flags, PrintService-log activity counts,
  printer connections, scan-to-email/folder verification item, print-management agents.
- **AzureHybrid** - Entra Connect detail: version, ADSync service and identity, staging mode and
  scheduler, last run, PTA agent, updater, Health agents, Seamless SSO indicator, sync errors.
- **ActiveDirectory** - DC inventory over LDAP (OS, site, GC, RODC, support status), FSMO per role,
  repadmin replication summary, SYSVOL replication engine, dcdiag (Deep), single-DC and all-FSMO flags.
- **Group Policy content inspection** (ActiveDirectory): GPO inventory with links, and server/UNC
  references from Preference XML, logon/startup scripts, folder redirection and Registry.pol, read
  from SYSVOL; GPP stored passwords are detected as present, never read. Fleet rollup flags GPO
  references to retiring servers.
- **DHCP** (options, failover, lease counts, AD authorization), **DNS** (conditional-forwarder
  targets, static zones), **EventLogs** (errors/warnings per workload area), **HyperV**
  (unattached VHD/ISO files), **VendorAgents** (print management, more RMMs), **BackupDR**
  (Backup Exec), **DecommissionReadiness** (Exchange, SMTP, application engine and Entra Connect
  factors; named decommission states).

### Findings, reports and fleet
- 68 new risk rules; findings carry `RiskCategory` (17 normalized categories), `ClientSafe` and
  `SourceServer`, appended to `ScopingRisks` and `wbs-inputs.csv` after the original columns.
- Internal HTML/dashboard/Markdown reports gained sections for every new area; the Markdown report
  numbers its sections automatically. The client report lists application components and, for
  `-ProjectType Decommission`, what must happen before retirement - never IPs, accounts or paths.
- Fleet rollup: `-RetiringServers` / `-TargetServers`, `fleet-correlations.json`, and correlation
  sections (stack versions and candidate source/target, target capacity, SQL, ODBC/UNC references,
  DNS references to retiring servers, SMTP clients, DCs, Entra Connect, guest/host relationships).

### CLI and GUI
- New parameters: `-ExchangeLogDays`, `-CopyExchangeRawLogs` (privacy-sensitive, off),
  `-IncludeSensitiveEvidence` (privacy-sensitive, off), `-HypervisorInventoryPath`. All 1.0
  parameters are unchanged.
- GUI Options tab: Migration scoping group (privacy options in red, warning on raw-log copy),
  inventory file picker, Exchange/SMTP lookback; the deep file scan is labelled expensive.

### Fixes found while building this
- Share names such as `Data_old` were not recognised by word-boundary regexes (underscore is a word
  character); repadmin `>60 days` deltas broke a whitespace-delimited parse.
- Found by the first live Exchange run: the collector loaded the
  `Microsoft.Exchange.Management.Powershell.Support` snap-in (it sorted first) instead of `.SnapIn`.
  Every cmdlet failed silently, and the run still reported `CmdletsAvailable=true` with empty
  connector, domain and queue datasets. The snap-in is now picked by name, and a snap-in without the
  Exchange cmdlets is reported as a limitation.
- GUI, found in the first hands-on test: the delivery and fleet scripts it loads set
  `$ErrorActionPreference = 'Stop'`, so any error in a button handler closed the whole window. Errors
  now show a message box and are logged to `%TEMP%\Discover-WindowsServer-GUI-errors.log`.
- GUI started from PowerShell 7: Windows PowerShell inherited PS7's module folders, could not load
  `Get-Credential`, and the Fleet tab's "Set credential..." button did nothing. PS7-only folders are
  removed from the module path at startup; cancelling a credential prompt stays silent.
- Connect-only SMTP traffic from loopback or the server's own addresses (Exchange health probes and
  proxy hops) no longer appears as "Possible SMTP client requires identification".
