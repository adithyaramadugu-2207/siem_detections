// Description: PostgreSQL, FortiClient EMS or IIS launches a shell, script host or Windows utility.
// CVE: CVE-2026-21643
// MITRE ATT&CK: T1059
// Technique scope: Command and Scripting Interpreter (Partial)
// Enterprise visibility: Partial
// Rule name: PostgreSQL, FortiClient EMS or IIS launches a shell, script host or Windows utility
// Prerequisites: crowdstrike-cql | Windows process creation with parent and child image paths on application servers
// Related YARA-L rule: fortinet_forticlient_ems_sqli_rce
// Severity: HIGH
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-21643
// False positives: Compare parent path and child arguments with signed deployment, maintenance and backup jobs.

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(postgres|FcmService|FortiClient.*EMS|w3wp)\.exe$/i
| ImageFileName=/(^|\\)(cmd|powershell|pwsh|wscript|cscript|rundll32|certutil)\.exe$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId])
