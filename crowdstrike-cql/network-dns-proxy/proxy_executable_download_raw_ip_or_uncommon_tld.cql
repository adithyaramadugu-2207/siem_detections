// General: Endpoint Download From Raw IPv4 URL
#event_simpleName=ProcessRollup2
| CommandLine=/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i
| ImageFileName=/(curl|wget|powershell|pwsh|bitsadmin|certutil|mshta)\.exe$/i
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
