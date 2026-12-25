// Description: Detects GitLab workhorse, gitaly, or runner control processes spawning unexpected shells or network tools (CVE-2026-97229).
// CVE: CVE-2026-97229
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-97229
// MITRE ATT&CK: T1195, T1059
// Severity: HIGH

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/^(gitlab-workhorse|gitaly|puma|gitlab-rails)/i
| ImageFileName=/(sh|bash|dash|python3?|curl|wget|nc)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
