// Local Admin Account Created on VPN/Edge Appliance (T1136)
#event_simpleName=ProcessRollup2 | ImageFileName=/(useradd|adduser|usermod)/i | table([@timestamp, cid, ComputerName, CommandLine])
