// WMI Event Subscription Persistence (T1546.003)
#event_simpleName=ProcessRollup2 | (CommandLine=/(CommandLineEventConsumer|__EventFilter|__FilterToConsumerBinding)/i OR (ParentBaseFileName=/^wmiprvse\.exe$/i AND ImageFileName=/(cmd|powershell|mshta|wscript)\.exe$/i)) | table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
