// General: Endpoint Cloud CLI Public Bucket / Snapshot Exposure Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(put-bucket-acl.*public-read|delete-public-access-block|modify-snapshot-attribute.*all|gsutil\s+iam\s+ch\s+allUsers)/i
| table([@timestamp, cid, ComputerName, UserName, CommandLine])
