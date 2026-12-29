// Description: CI runner child references account changes or cloud identity commands.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1098
// Technique scope: Account Manipulation (Partial)
// Rule name: CI runner child references account changes or cloud identity commands
// Prerequisites: CrowdStrike Falcon LogScale | source-control | Runner host process creation with parent and arguments
// Related YARA-L rule: cicd_self_hosted_runner_persistence
// Scope: Validate parent context and expected administrative activity.
// Severity: HIGH
// Enterprise visibility: Partial
// Tuning: Review the account modification branch separately from cloud discovery.

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(Runner\.Listener|Runner\.Worker|gitlab-runner)/i
| CommandLine=/(authorized_keys|useradd|schtasks|aws\s+sts|az\s+account)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
