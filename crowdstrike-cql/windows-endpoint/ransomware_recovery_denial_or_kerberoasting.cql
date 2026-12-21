// Shadow Copy / Recovery Inhibition or Anomalous RC4 Kerberoasting Burst
#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|wbadmin.*delete.*catalog|bcdedit.*recoveryenabled.*no)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
