// General: Endpoint / AD Logon Failure Burst Hunt (Windows 4625 / EDR)
#event_simpleName=/UserLogonFailed/
| groupBy([cid, RemoteAddressIP4], function=[count(as=fail_count), count(UserName, distinct=true, as=distinct_users)])
| fail_count >= 10 AND distinct_users >= 5
