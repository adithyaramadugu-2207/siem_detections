// Description: Shell executing an IAM command. Correlate identity and cloud changes in SecOps.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: ai_coordinated_multi_plane_orchestration

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(powershell|pwsh|cmd|bash|sh)(\.exe)?$/i
| CommandLine=/(aws\s+iam|az\s+ad|gcloud\s+iam|Connect-MgGraph)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
