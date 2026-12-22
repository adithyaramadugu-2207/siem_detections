// Description: Flags command lines piping curl or wget output to an interpreter.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.004, T1105
// Severity: HIGH
// Related YARA-L rule: linux_curl_wget_pipe_to_shell

#event_simpleName=ProcessRollup2 | CommandLine=/(curl|wget).*\|\s*(sh|bash|python|perl)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
