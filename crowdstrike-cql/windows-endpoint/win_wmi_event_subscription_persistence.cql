// Description: Flags WMI subscription artifacts or WMI provider child interpreters.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.003
// Severity: HIGH
// Related YARA-L rule: win_wmi_event_subscription_persistence

#event_simpleName=ProcessRollup2 | (CommandLine=/(CommandLineEventConsumer|__EventFilter|__FilterToConsumerBinding)/i OR (ParentBaseFileName=/^wmiprvse\.exe$/i AND ImageFileName=/(cmd|powershell|mshta|wscript)\.exe$/i)) | table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
