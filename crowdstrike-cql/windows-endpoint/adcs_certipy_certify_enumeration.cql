// ADCS Enumeration or Abuse Tooling (T1649)
#event_simpleName=ProcessRollup2
| CommandLine=/(Certify\.exe|certipy|ForgeCert|certutil.*-template|certutil.*-ca)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
