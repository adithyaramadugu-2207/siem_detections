// SharePoint ToolShell Chain (CVE-2025-49704 et al.)
(#event_simpleName=ProcessRollup2 ParentBaseFileName=/^w3wp\.exe$/i ImageFileName=/(cmd|powershell|pwsh|wscript|cscript|certutil|rundll32)\.exe$/i)
OR
(#event_simpleName=/FileWritten$/ ParentBaseFileName=/^w3wp\.exe$/i TargetFileName=/(_layouts|inetpub|WebServerExtensions).*\.(aspx|ashx|asmx|dll|ps1)$/i)
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetFileName])
