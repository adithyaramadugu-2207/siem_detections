// Description: Flags namespace utility launches with mount, PID or init process targeting options.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: k8s_container_escape_nsenter_or_mount
// MITRE ATT&CK: T1611
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/\/nsenter$/ | CommandLine=/(--target\s+1|--mount|--pid)/ | table([@timestamp, cid, ComputerName, CommandLine])
