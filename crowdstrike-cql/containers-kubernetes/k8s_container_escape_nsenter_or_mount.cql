// Container Escape Attempt via nsenter or chroot (T1611)
#event_simpleName=ProcessRollup2 | ImageFileName=/\/nsenter$/ | CommandLine=/--target\s+1/ | table([@timestamp, cid, ComputerName, CommandLine])
