// Description: A process under a temporary or home directory launches a Linux shell or Python as root. Verify parent privileges and how the child obtained root access.
// CVE: CVE-2026-52910
// MITRE ATT&CK: T1059
// Technique scope: Command and Scripting Interpreter (Partial)
// Rule name: A process under a temporary or home directory launches a Linux shell or Python as root
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, UID, cid, aid, ImageFileName, ParentProcessId, TargetProcessId, UserName, CommandLine, ComputerName
// Related YARA-L rule: linux_temp_or_home_parent_root_shell_or_python
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-52910
// Original tags: T1068
// Severity: CRITICAL
// Enterprise visibility: Partial
// Scope: Include the parent launch in the search interval for process ID resolution.

#event_simpleName=ProcessRollup2 event_platform=Lin UID=0
| ImageFileName=/\/(sh|bash|dash|zsh|python3?)$/
| join(query={#event_simpleName=ProcessRollup2 event_platform=Lin | ImageFileName=/^\/(tmp|dev\/shm|var\/tmp|home)\// | ImageFileName!=/\/(sudo|su|pkexec)$/ | ParentImage := ImageFileName}, field=[cid,aid,ParentProcessId], key=[cid,aid,TargetProcessId], include=[ParentImage])
| table([@timestamp, cid, aid, ComputerName, UserName, ParentImage, ImageFileName, CommandLine])
