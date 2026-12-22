// Anomalous DNS NULL or MX Record Query Burst (T1071.004)
#event_simpleName=DnsRequest | groupBy([cid, ComputerName, DomainName], function=count()) | _count >= 50
