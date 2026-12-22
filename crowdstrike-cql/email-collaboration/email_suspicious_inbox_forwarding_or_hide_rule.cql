// General: Endpoint Hunt for Exchange/M365 Inbox Rule PowerShell Cmdlets
#event_simpleName=ProcessRollup2
| CommandLine=/(New-InboxRule|Set-InboxRule|Set-Mailbox.*ForwardingSmtpAddress)/i
| table([@timestamp, cid, ComputerName, UserName, CommandLine])
