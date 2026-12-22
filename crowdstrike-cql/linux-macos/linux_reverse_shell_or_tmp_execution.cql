// Description: Flags programs running from temporary directories or commands containing reverse shell indicators.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: linux_reverse_shell_or_tmp_execution
// MITRE ATT&CK: T1059.004
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | (ImageFileName=/^\/(tmp|dev\/shm|var\/tmp)\//i OR CommandLine=/(bash\s+-i|\/dev\/tcp\/|nc\s+-e|python.*pty\.spawn)/i) | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
