// Outbound Legacy Protocol (Telnet 23 / IRC 6667) (T1071)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(23|6667|6697)$/ | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort])
