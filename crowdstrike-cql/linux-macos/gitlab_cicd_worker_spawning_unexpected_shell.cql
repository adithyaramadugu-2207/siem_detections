// Description: GitLab service starts a shell or network utility.
// CVE: No specific CVE mapped
// Rule name: GitLab service starts a shell or network utility
// Prerequisites: CrowdStrike Falcon LogScale | linux-macos | Linux process creation with parent and child images
// Related YARA-L rule: gitlab_cicd_worker_spawning_unexpected_shell
// Scope: Validate parent context and expected administrative activity.
// Severity: HIGH
// MITRE ATT&CK: T1059.004
// Enterprise visibility: Partial
// Tuning: Inspect child arguments and exclude known maintenance tasks.

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/^(gitlab-workhorse|gitaly|puma|gitlab-rails)/i
| ImageFileName=/(sh|bash|dash|python3?|curl|wget|nc)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
