// Description: Shell executing an IAM command. Correlate identity and cloud changes in SecOps.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059
// Technique scope: Command and Scripting Interpreter (Partial)
// Rule name: Identity group change, a cloud IAM change and a shell running IAM commands share an actor
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName, ParentBaseFileName
// Related YARA-L rule: identity_group_change_a_cloud_iam_change_and_a_shell_running_iam_commands_share_an_actor
// Severity: HIGH
// Enterprise visibility: Partial
// Scope: Endpoint evidence only. Correlate identity and cloud activity for this actor within five minutes in the SIEM.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(powershell|pwsh|cmd|bash|sh)(\.exe)?$/i
| CommandLine=/(aws\s+iam|az\s+ad|gcloud\s+iam|Connect-MgGraph)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
