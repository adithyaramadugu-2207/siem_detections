// High-Volume Long-Subdomain DNS Queries (Tunneling) (T1071.004, T1048.003)
#event_simpleName=DnsRequest | length(DomainName) > 65 | groupBy([cid, ComputerName, DomainName], function=count()) | _count >= 20
