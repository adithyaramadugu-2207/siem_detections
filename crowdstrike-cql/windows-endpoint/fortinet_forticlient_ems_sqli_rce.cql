// Description: Detects PostgreSQL or FortiClient EMS/IIS server processes spawning command/script interpreters (CVE-2026-21643).
// CVE: CVE-2026-21643
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-21643
// MITRE ATT&CK: T1190, T1552, T1059
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(postgres|FcmService|FortiClient.*EMS|w3wp)\.exe$/i
| ImageFileName=/(^|\\)(cmd|powershell|pwsh|wscript|cscript|rundll32|certutil)\.exe$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId])
