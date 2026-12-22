// Rogue Identity Federation / SAML IdP Added (T1484.002)
#event_simpleName=ProcessRollup2 | CommandLine=/(Set-MsolDomainAuthentication|New-MgDomainFederationConfiguration)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
