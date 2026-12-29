// Description: Flags WMI subscription artifacts or WMI provider child interpreters.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.003
// Technique scope: Windows Management Instrumentation Event Subscription (Partial)
// Rule name: WMI subscription artifacts or WMI provider child interpreters
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: wmi_subscription_artifacts_or_wmi_provider_child_interpreters
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | (CommandLine=/(CommandLineEventConsumer|__EventFilter|__FilterToConsumerBinding)/i OR (ParentBaseFileName=/^wmiprvse\.exe$/i AND ImageFileName=/(^|[\\\/])(cmd|powershell|mshta|wscript)\.exe$/i)) | table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
