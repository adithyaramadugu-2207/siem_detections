// Direct Outbound Port 53 Bypassing Internal DNS Servers (T1071.004)
#event_simpleName=NetworkConnectIP4 | RemotePort=53 | RemoteAddressIP4!=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/ | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4])
