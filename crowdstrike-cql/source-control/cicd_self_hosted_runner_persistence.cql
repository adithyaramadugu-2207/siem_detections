// CI/CD Self-Hosted Runner Persistence (T1059, T1098)
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(Runner\.Listener|Runner\.Worker|gitlab-runner)/i
| CommandLine=/(authorized_keys|useradd|schtasks|aws\s+sts|az\s+account)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
