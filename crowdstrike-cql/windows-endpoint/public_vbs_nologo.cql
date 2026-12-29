// Description: Console script host runs a public profile VBScript without its banner.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.005
// Technique scope: Visual Basic (Direct)
// Rule name: Console script host runs a public profile VBScript without its banner
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: console_script_host_runs_a_public_profile_vbscript_without_its_banner
// Severity: MEDIUM
// Rationale: Shared storage allows script substitution.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check deployment logon scripts and file provenance.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cscript\.exe$/i
| CommandLine=/\/\/nologo/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.vbs/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
