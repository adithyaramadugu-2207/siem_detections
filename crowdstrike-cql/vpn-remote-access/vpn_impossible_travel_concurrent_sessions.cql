// Concurrent VPN Sessions From Distinct Countries (T1078, T1133)
#event_simpleName=ProcessRollup2 | ImageFileName=/(PanGPA|vpnui|FortiClient)\.exe$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
