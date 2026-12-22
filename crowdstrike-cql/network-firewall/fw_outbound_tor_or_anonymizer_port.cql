// Outbound Connection to Known Tor / SOCKS Ports (9001/9050/1080) (T1090.003)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(1080|9001|9030|9050|9150)$/ | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort])
