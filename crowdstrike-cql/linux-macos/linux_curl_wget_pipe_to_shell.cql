// Description: Flags command lines piping curl or wget output to an interpreter.
// CVE: No specific CVE mapped
// Rule name: Command lines piping curl or wget output to an interpreter
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: command_lines_piping_curl_or_wget_output_to_an_interpreter
// Severity: HIGH
// MITRE ATT&CK: T1059.004, T1105
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(curl|wget).*\|\s*(sh|bash|python|perl)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
