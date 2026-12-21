// Windows CLFS Driver LPE (CVE-2025-29824, CVE-2025-32701)
#event_simpleName=/FileWritten$/
| TargetFileName=/\\(Users|Temp|ProgramData)\\.*\.blf$/i
| ParentBaseFileName!=/^(tiworker|trustedinstaller)\.exe$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, TargetFileName])
