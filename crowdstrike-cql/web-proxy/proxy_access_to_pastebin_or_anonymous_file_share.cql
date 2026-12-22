// Access to Paste Sites or Anonymous File-Sharing Domains (T1102, T1567)
#event_simpleName=DnsRequest | DomainName=/(pastebin\.com|hastebin\.com|transfer\.sh|mega\.nz)/i | table([@timestamp, cid, ComputerName, DomainName])
