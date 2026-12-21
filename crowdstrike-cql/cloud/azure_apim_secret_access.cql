// Azure APIM Incorrect Authorization (CVE-2026-139934) - Endpoint Azure CLI Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(az\s+apim|az\s+keyvault\s+secret\s+(show|list)|Get-AzKeyVaultSecret|Get-AzApiManagementNamedValue)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
