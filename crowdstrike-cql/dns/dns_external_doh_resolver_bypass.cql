// DNS-over-HTTPS (DoH) Resolver Query Bypassing Corporate DNS (T1071.004)
#event_simpleName=DnsRequest | DomainName=/(dns\.google|cloudflare-dns\.com|dns\.quad9\.net)/i | table([@timestamp, cid, ComputerName, DomainName])
