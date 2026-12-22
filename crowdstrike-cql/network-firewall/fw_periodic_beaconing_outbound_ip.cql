// High-Frequency Periodic Outbound Connections to Single IP (T1071)
#event_simpleName=NetworkConnectIP4 | groupBy([cid, ComputerName, ImageFileName, RemoteAddressIP4], function=count()) | _count >= 120
