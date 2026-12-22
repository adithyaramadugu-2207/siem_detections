// High-Volume Outbound ICMP Traffic (ICMP Tunneling) (T1095)
#event_simpleName=NetworkConnectIP4 | Protocol=1 | groupBy([cid, ComputerName, RemoteAddressIP4], function=count()) | _count >= 100
