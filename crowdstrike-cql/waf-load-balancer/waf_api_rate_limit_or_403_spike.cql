// High-Volume HTTP 401/403/429 Spike Against API Gateway (T1110, T1595)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(80|443)$/ | groupBy([cid, ComputerName, RemoteAddressIP4], function=count()) | _count >= 200
