// Outbound HTTP/WebSocket Access to Cryptomining Pools (T1496)
#event_simpleName=DnsRequest | DomainName=/(minexmr|nanopool|f2pool|supportxmr)/i | table([@timestamp, cid, ComputerName, DomainName])
