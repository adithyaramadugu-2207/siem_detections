// Linux Kernel Module Load via insmod or modprobe (T1547.006)
#event_simpleName=ProcessRollup2 | ImageFileName=/\/(insmod|modprobe)$/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
