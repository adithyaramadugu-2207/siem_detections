// Single Account Brute Force / Repeated Lockout (T1110.001)
#event_simpleName=/UserLogonFailed/ | groupBy([cid, UserName], function=count(as=fails)) | fails >= 15
