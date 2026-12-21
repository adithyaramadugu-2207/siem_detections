// F5 BIG-IP Privileged API Abuse (CVE-2026-41225) - iControl Tooling Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/\/mgmt\/tm\/(util\/bash|sys|auth)/i
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
