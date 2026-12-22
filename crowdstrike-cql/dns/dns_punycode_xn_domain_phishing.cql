// DNS Query to Punycode (xn--) Homograph Domain (T1566.002)
#event_simpleName=DnsRequest | DomainName=/(^|\.)xn--/i | table([@timestamp, cid, ComputerName, DomainName])
