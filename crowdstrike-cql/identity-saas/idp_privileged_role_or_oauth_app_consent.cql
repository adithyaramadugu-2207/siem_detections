// General: Endpoint Hunt for Azure AD / Graph PowerShell Role or OAuth Consent
#event_simpleName=ProcessRollup2
| CommandLine=/(New-MgRoleManagementDirectoryRoleAssignment|Add-AzureADDirectoryRoleMember|New-AzureADServiceAppRoleAssignment)/i
| table([@timestamp, cid, ComputerName, UserName, CommandLine])
