// General: Linux/macOS Reverse Shell or /tmp Execution
#event_simpleName=ProcessRollup2
| (TargetFileName=/^\/(tmp|dev\/shm|var\/tmp)\//i OR CommandLine=/(bash\s+-i|\/dev\/tcp\/|nc\s+-e|mkfifo.*nc|python.*pty\.spawn)/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
