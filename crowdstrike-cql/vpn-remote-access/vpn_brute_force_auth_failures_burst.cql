// VPN Gateway Password Spray / Brute-Force Burst (T1110)
#event_simpleName=/UserLogonFailed/ | groupBy([cid, RemoteAddressIP4], function=count()) | _count >= 20
