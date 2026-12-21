// PAN-OS GlobalProtect Auth Bypass (CVE-2026-0257) - Post-VPN Endpoint / Remote Access Hunt
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/
| RemotePort=/^(22|3389|445|5985|5986)$/
| LocalPort!=0
| groupBy([cid, ComputerName, UserName, RemoteAddressIP4, RemotePort], function=count())
| _count > 5
