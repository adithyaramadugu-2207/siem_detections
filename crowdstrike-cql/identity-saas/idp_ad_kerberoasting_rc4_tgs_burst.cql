// Active Directory Kerberoasting RC4 (0x17) TGS Burst (T1558.003)
#event_simpleName=ProcessRollup2 | CommandLine=/(Rubeus.*kerberoast|Invoke-Kerberoast|GetUserSPNs)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
