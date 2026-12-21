// Ivanti Connect Secure Post-VPN Credential Replay / Lateral Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(procdump|comsvcs\.dll|ntdsutil|vssadmin\s+create\s+shadow)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
