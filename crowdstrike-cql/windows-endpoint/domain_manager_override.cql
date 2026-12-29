// Description: Environment utility persists a machine-wide .NET domain manager assembly override.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.014
// Technique scope: AppDomainManager (Partial)
// Rule name: Environment utility persists a machine-wide .NET domain manager assembly override
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: environment_utility_persists_a_machine_wide_net_domain_manager_assembly_override
// Severity: HIGH
// Rationale: Subsequent managed processes may load an unexpected assembly.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved runtime instrumentation, type override and loaded assembly.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)setx\.exe$/i
| CommandLine=/APPDOMAIN_MANAGER_ASM/i
| CommandLine=/\s+\/M/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
