// Outbound HTTPS to Self-Signed or Unverified Certificate (T1573)
#event_simpleName=ProcessRollup2 | CommandLine=/(curl\s+-k|--insecure|ServerCertificateValidationCallback)/i | table([@timestamp, cid, ComputerName, CommandLine])
