// Help-Desk Vishing & OAuth/AiTM Token Theft - Endpoint RMM / Device-Code Auth Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(devicelogin|device_code|oauth2\/devicecode)/i OR ImageFileName=/(anydesk|teamviewer|screenconnect|splashtop|quickassist)\.exe$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
