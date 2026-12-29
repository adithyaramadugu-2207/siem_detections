// Description: Flags namespace utility launches with mount, PID or init process targeting options.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1611
// Technique scope: Escape to Host (Partial)
// Rule name: Namespace utility launches with mount, PID or init process targeting options
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Containers kubernetes
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName
// Related YARA-L rule: namespace_utility_launches_with_mount_pid_or_init_process_targeting_options
// Severity: CRITICAL
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/\/nsenter$/ | CommandLine=/(--target\s+1|--mount|--pid)/ | table([@timestamp, cid, ComputerName, CommandLine])
