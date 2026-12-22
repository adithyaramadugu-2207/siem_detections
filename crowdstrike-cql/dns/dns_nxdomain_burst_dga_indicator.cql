// High-Volume NXDOMAIN Responses (DGA Beacon) (T1568.002)
#event_simpleName=DnsRequest | groupBy([cid, ComputerName], function=count(DomainName, distinct=true, as=domains)) | domains >= 100
