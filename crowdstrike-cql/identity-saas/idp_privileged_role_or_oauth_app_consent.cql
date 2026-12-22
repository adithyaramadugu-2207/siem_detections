// Privileged Role Assignment or OAuth App Consent (T1098.003, T1550.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(New-MgRoleManagementDirectoryRoleAssignment|Add-AzureADDirectoryRoleMember)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
