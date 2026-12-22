// Outbound Traffic to Telegram Bot API or Discord Webhooks (T1102.002)
#event_simpleName=DnsRequest | DomainName=/(api\.telegram\.org|discord\.com)/i | table([@timestamp, cid, ComputerName, DomainName])
