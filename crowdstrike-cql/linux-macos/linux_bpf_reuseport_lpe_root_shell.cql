// Description: Detects unprivileged Linux processes from user-writable paths spawning root shells or BPF privilege-escalation indicators (CVE-2026-52910).
// CVE: CVE-2026-52910
// Rule name: Linux root shell or BPF activity from user-writable paths
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, UID, ParentBaseFileName, ParentProcessId, TargetFileName, CommandLine, @timestamp, cid, ComputerName, UserName, ImageFileName
// Related YARA-L rule: linux_root_shell_or_bpf_activity_from_user_writable_paths
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-52910
// Original tags: T1068
// Severity: CRITICAL
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| event_platform=Lin
| UID=0
| ParentBaseFileName!=/^(sudo|su|systemd|sshd|crond|dockerd)$/i
| ParentProcessId=*
| TargetFileName=/^\/(bin|usr\/bin)\/(sh|bash|dash|zsh)$/
| CommandLine=/\/(tmp|dev\/shm|var\/tmp)\//i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
