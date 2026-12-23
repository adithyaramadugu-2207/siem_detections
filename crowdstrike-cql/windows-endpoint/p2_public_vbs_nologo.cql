// Description: Console script host runs a public profile VBScript without its banner.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Shared storage allows script substitution.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check deployment logon scripts and file provenance.
// MITRE ATT&CK: T1059.005
// Enterprise visibility: Direct
// Related YARA-L rule: p2_public_vbs_nologo

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cscript\.exe$/i
| CommandLine=/\/\/nologo/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.vbs/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
