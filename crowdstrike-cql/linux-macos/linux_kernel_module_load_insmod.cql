// Description: Flags kernel module loaders referencing module files in temporary or home directories.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.006
// Severity: HIGH
// Related YARA-L rule: linux_kernel_module_load_insmod

#event_simpleName=ProcessRollup2 | ImageFileName=/\/(insmod|modprobe)$/ | CommandLine=/\/(tmp|var\/tmp|dev\/shm|home)\/.*\.ko/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
