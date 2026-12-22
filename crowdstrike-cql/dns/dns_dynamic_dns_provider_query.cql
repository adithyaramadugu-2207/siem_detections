// DNS Queries to Dynamic DNS (DDNS) Providers (T1568.001)
#event_simpleName=DnsRequest | DomainName=/(duckdns\.org|no-ip\.com|dyndns\.org|ddns\.net|ngrok\.io)/i | table([@timestamp, cid, ComputerName, DomainName])
