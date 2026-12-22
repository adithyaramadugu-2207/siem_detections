// Mailbox FullAccess / SendAs Delegation Granted (T1098, T1114)
#event_simpleName=ProcessRollup2 | CommandLine=/(Add-MailboxPermission|Add-RecipientPermission)/i | table([@timestamp, cid, ComputerName, CommandLine])
