// VPN Login From Hosting/VPS or Tor Exit Infrastructure (T1133, T1090)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(9001|9050)$/ | table([@timestamp, cid, ComputerName, RemoteAddressIP4])
