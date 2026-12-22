// DLP: Sensitive Data Upload to Personal Cloud / AI Tool (T1567.002)
#event_simpleName=ProcessRollup2 | ImageFileName=/(rclone|megasync)(\.exe)?$/i | table([@timestamp, cid, ComputerName, CommandLine])
