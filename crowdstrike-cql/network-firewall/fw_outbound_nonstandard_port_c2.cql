// Outbound Connection on Uncommon High Port From Server (T1571)
#event_simpleName=NetworkConnectIP4 | RemotePort > 1024 | RemotePort != 8080 | RemotePort != 8443 | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort])
