// Cloud Secrets Manager / Key Vault Bulk Secret Retrieval (T1552.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(get-secret-value|keyvault\s+secret\s+show|secrets\s+versions\s+access)/i | table([@timestamp, cid, ComputerName, CommandLine])
