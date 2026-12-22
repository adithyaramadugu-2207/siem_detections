// DLP: Mass File Download From SharePoint / Google Drive (T1213)
#event_simpleName=ProcessRollup2 | CommandLine=/(rclone|azcopy).*download/i | table([@timestamp, cid, ComputerName, CommandLine])
