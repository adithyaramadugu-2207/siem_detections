// Cloud Storage Bucket or Snapshot Exposed Publicly (T1530, T1537)
#event_simpleName=ProcessRollup2 | CommandLine=/(public-read|delete-public-access-block|allUsers)/i | table([@timestamp, cid, ComputerName, CommandLine])
