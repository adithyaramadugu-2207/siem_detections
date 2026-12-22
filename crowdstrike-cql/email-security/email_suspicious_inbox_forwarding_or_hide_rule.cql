// External Email Auto-Forwarding or Hide Inbox Rule (T1114.003, T1564.008)
#event_simpleName=ProcessRollup2 | CommandLine=/(New-InboxRule|Set-InboxRule|ForwardingSmtpAddress)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
