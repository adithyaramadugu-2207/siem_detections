// Description: Flags kernel module loaders referencing module files in temporary or home directories.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.006
// Technique scope: Kernel Modules and Extensions (Partial)
// Rule name: Kernel module loaders referencing module files in temporary or home directories
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: kernel_module_loaders_referencing_module_files_in_temporary_or_home_directories
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/\/(insmod|modprobe)$/ | CommandLine=/\/(tmp|var\/tmp|dev\/shm|home)\/.*\.ko/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
