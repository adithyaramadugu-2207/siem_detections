// Outbound HTTP Access to High-Risk / Uncommon TLDs (.top/.xyz/.tk/.zip) (T1071.001)
#event_simpleName=DnsRequest | DomainName=/\.(top|xyz|tk|ml|ga|cf|zip|mov)$/i | table([@timestamp, cid, ComputerName, DomainName])
