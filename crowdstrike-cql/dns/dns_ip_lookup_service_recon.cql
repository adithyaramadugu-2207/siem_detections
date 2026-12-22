// External IP Discovery via DNS/HTTP Check Services (T1016)
#event_simpleName=DnsRequest | DomainName=/(icanhazip\.com|ifconfig\.me|api\.ipify\.org|checkip\.amazonaws\.com)/i | table([@timestamp, cid, ComputerName, DomainName])
