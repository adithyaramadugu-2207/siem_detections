// Inbound Internet Connection Allowed to RDP/SMB/WinRM (T1133)
#event_simpleName=NetworkReceiveAcceptIP4 | LocalPort=/^(445|3389|5985|5986)$/ | table([@timestamp, cid, ComputerName, RemoteAddressIP4, LocalPort])
