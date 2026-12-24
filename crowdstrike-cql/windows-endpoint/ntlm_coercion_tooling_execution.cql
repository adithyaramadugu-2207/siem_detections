// NTLM Coercion & Relay Tooling Execution (T1187, T1557.001)
#event_simpleName=ProcessRollup2
| CommandLine=/(PetitPotam|SpoolSample|DFSCoerce|ShadowCoerce|ntlmrelayx|krbrelayx)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
