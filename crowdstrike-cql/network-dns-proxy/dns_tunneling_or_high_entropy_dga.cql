// General: Endpoint High-Length DNS Request Hunt
#event_simpleName=DnsRequest
| length(DomainName) > 65
| groupBy([cid, ComputerName, DomainName], function=count())
| _count >= 20
