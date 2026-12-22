// High-Volume Outbound HTTP POST Requests to External Host (T1041)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(80|443)$/ | groupBy([cid, ComputerName, RemoteAddressIP4], function=count()) | _count >= 150
