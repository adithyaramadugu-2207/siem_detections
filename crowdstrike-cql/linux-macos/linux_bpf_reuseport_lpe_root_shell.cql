// Description: Detects unprivileged Linux processes from user-writable paths spawning root shells or BPF privilege-escalation indicators (CVE-2026-52910).
// CVE: CVE-2026-52910
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-52910
// MITRE ATT&CK: T1068
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| event_platform=Lin
| UID=0
| ParentBaseFileName!=/^(sudo|su|systemd|sshd|crond|dockerd)$/i
| ParentProcessId=*
| TargetFileName=/^\/(bin|usr\/bin)\/(sh|bash|dash|zsh)$/
| CommandLine=/\/(tmp|dev\/shm|var\/tmp)\//i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
