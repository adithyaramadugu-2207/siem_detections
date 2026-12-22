// Pod Created Mounting Sensitive HostPath (/etc, /var/run/docker.sock) (T1611)
#event_simpleName=ProcessRollup2 | CommandLine=/(\/var\/run\/docker\.sock|containerd\.sock)/i | table([@timestamp, cid, ComputerName, CommandLine])
