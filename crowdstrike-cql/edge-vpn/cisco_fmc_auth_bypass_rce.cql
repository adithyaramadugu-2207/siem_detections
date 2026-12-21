// Cisco Secure FMC Auth Bypass (CVE-2026-20079) - Linux Management Account Creation Hunt
#event_simpleName=ProcessRollup2
| ImageFileName=/(useradd|adduser|usermod)/i
| CommandLine=/-G\s+(sudo|wheel|root)|-u\s+0/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
