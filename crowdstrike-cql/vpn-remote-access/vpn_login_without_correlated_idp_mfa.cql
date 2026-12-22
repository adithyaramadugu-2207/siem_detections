// VPN Session Login Lacking Correlated IdP MFA/SSO (T1190, T1133, T1550)
#event_simpleName=NetworkConnectIP4 | RemoteAddressIP4=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/ | RemotePort=/^(22|3389|445|5985)$/ | groupBy([cid, ComputerName, UserName], function=count()) | _count > 5
