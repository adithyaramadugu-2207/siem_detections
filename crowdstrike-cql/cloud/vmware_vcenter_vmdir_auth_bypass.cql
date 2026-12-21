// VMware vCenter vmdir Auth Bypass (CVE-2026-123903) - Admin Jump-Host / PowerCLI Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(Connect-VIServer|New-VIAccount|New-SsoPersonUser|vmdir)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
