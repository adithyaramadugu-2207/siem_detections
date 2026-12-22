// Description: Flags namespace utility launches with mount, PID or init process targeting options.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1611
// Severity: CRITICAL
// Related YARA-L rule: k8s_container_escape_nsenter_or_mount

#event_simpleName=ProcessRollup2 | ImageFileName=/\/nsenter$/ | CommandLine=/(--target\s+1|--mount|--pid)/ | table([@timestamp, cid, ComputerName, CommandLine])
