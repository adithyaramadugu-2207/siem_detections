// IdP Password Spray Followed by Successful Login (T1110.003, T1078)
#event_simpleName=/UserLogonFailed/ | groupBy([cid, RemoteAddressIP4], function=[count(as=fails), count(UserName, distinct=true, as=users)]) | fails >= 10 AND users >= 5
