// General: Internal Lateral Movement Port Sweep (Endpoint)
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/
| RemotePort=/^(22|135|445|3389|5985|5986)$/
| groupBy([cid, ComputerName], function=count(RemoteAddressIP4, distinct=true, as=distinct_targets))
| distinct_targets >= 10
