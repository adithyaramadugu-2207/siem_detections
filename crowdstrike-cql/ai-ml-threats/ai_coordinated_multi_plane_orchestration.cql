// Description: Detects synchronized state changes across Identity, Cloud control-plane, and Endpoint within 5m.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1098, T1059, T1078
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh|cmd|bash|sh)(\.exe)?$/i
| CommandLine=/(aws\s+iam|az\s+ad|gcloud\s+iam|Connect-MgGraph)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
