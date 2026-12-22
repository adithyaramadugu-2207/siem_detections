// MFA Method Removed or Disabled for User Account (T1556.006)
#event_simpleName=ProcessRollup2 | CommandLine=/(Reset-MsolStrongAuthenticationMethodByUpn|Remove-MgUserAuthenticationMethod)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
