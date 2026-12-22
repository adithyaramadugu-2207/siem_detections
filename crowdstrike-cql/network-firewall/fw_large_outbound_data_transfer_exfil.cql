// Large Outbound Data Transfer (>500MB Single Session) (T1048)
#event_simpleName=NetworkConnectIP4 | RemoteAddressIP4!=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/ | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort])
