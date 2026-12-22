// HTTP CONNECT Tunneling to Non-443 Port (T1572)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(8080|3128|8888)$/ | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort])
