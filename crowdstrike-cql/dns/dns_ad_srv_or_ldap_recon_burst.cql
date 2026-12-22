// Internal AD SRV / _ldap / _kerberos DNS Enumeration Burst (T1018)
#event_simpleName=DnsRequest | DomainName=/(_ldap\._tcp|_kerberos\._tcp)/i | groupBy([cid, ComputerName], function=count()) | _count >= 25
