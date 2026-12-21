// Barracuda ESG OS Command Injection (CVE-2026-151754) - Management Host Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(curl|wget|python|powershell).*(barracuda|esg|config_import)/i
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
