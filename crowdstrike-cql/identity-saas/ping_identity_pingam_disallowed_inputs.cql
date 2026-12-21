// Ping Identity PingAM Disallowed Inputs (CVE-2026-133146) - Java App Server Shell Hunt
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(java|tomcat.*)\.exe$/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
