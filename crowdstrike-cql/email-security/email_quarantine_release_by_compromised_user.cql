// Suspicious Quarantine Message Release or URL Click (T1566.002)
#event_simpleName=DnsRequest | DomainName=/(urldefense|safelinks)/i | table([@timestamp, cid, ComputerName, DomainName])
