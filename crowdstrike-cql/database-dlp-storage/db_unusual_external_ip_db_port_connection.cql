// Direct Connection to Database Port (1433/3306/5432) From External IP (T1190)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(1433|1521|3306|5432|27017)$/ | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4, RemotePort])
