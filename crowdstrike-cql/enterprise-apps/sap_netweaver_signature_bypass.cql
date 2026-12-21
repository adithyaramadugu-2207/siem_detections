// SAP NetWeaver Signature Bypass (CVE-2026-120017)
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(sapstartsrv|disp\+work|icman)/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
