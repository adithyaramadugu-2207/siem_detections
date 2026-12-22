// Conditional Access or IdP Policy Modified/Disabled (T1562)
#event_simpleName=ProcessRollup2 | CommandLine=/(Set-AzureADMSConditionalAccessPolicy|Update-MgIdentityConditionalAccessPolicy)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
