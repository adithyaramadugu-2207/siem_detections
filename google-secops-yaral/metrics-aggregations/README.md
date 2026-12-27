# Google SecOps aggregation rules

[Repository index](../../README.md#complete-rule-index) · [Deployment guide](../../attack/README.md#deployment)

These 32 SIEM-only rules aggregate events in a match window. Open a rule to check its grouping keys, aggregate functions, threshold and suppression settings.

## Before deployment

1. Verify that the source populates grouping fields and event IDs. Keep tenants separate and check whether retransmissions affect counts.
2. Measure normal volumes by host or account across a maintenance cycle. Investigate scheduled jobs before tuning thresholds.
3. Replay events below, at and above each threshold. Test split identities, duplicate events and times just outside the window. Verify the resulting alert fields in SecOps.

## Rules included

1. [`successful_logins_eight_hosts_one_ip`](successful_logins_eight_hosts_one_ip.yaral)
2. [`identity_denials_then_sensitive_operations`](identity_denials_then_sensitive_operations.yaral)
3. [`successful_login_after_multi_ip_blocks`](successful_login_after_multi_ip_blocks.yaral)
4. [`outbound_small_flows_low_byte_stddev`](outbound_small_flows_low_byte_stddev.yaral)
5. [`cloud_vm_creation_or_update_burst`](cloud_vm_creation_or_update_burst.yaral)
6. [`cloud_identity_four_principal_locations`](cloud_identity_four_principal_locations.yaral)
7. [`cloud_discovery_six_api_operations`](cloud_discovery_six_api_operations.yaral)
8. [`cloud_identity_three_iam_change_operations`](cloud_identity_three_iam_change_operations.yaral)
9. [`cloud_secret_reads_ten_secret_names`](cloud_secret_reads_ten_secret_names.yaral)
10. [`cloud_object_reads_over_one_gib`](cloud_object_reads_over_one_gib.yaral)
11. [`mailbox_access_send_or_rule_event_burst`](mailbox_access_send_or_rule_event_burst.yaral)
12. [`mail_sender_twenty_distinct_recipients`](mail_sender_twenty_distinct_recipients.yaral)
13. [`host_three_browser_profile_files_accessed`](host_three_browser_profile_files_accessed.yaral)
14. [`host_interpreter_utility_launches_multiple_parents`](host_interpreter_utility_launches_multiple_parents.yaral)
15. [`windows_utility_launches_three_image_paths`](windows_utility_launches_three_image_paths.yaral)
16. [`process_image_file_changes_across_25_paths`](process_image_file_changes_across_25_paths.yaral)
17. [`repeated_recovery_or_disk_wipe_commands`](repeated_recovery_or_disk_wipe_commands.yaral)
18. [`outbound_over_256_mib_sent_low_return_traffic`](outbound_over_256_mib_sent_low_return_traffic.yaral)
19. [`blocked_logins_50_events_25_accounts`](blocked_logins_50_events_25_accounts.yaral)
20. [`blocked_logins_mfa_or_denial_markers`](blocked_logins_mfa_or_denial_markers.yaral)
21. [`oauth_consent_events_three_users_one_app`](oauth_consent_events_three_users_one_app.yaral)
22. [`blocked_logins_15_events_ten_accounts`](blocked_logins_15_events_ten_accounts.yaral)
23. [`kubernetes_exec_or_secret_events_five_resources`](kubernetes_exec_or_secret_events_five_resources.yaral)
24. [`kubernetes_exec_secret_or_rolebinding_three_namespaces`](kubernetes_exec_secret_or_rolebinding_three_namespaces.yaral)
25. [`unix_discovery_admin_utility_launch_burst`](unix_discovery_admin_utility_launch_burst.yaral)
26. [`internal_connections_15_targets_three_remote_ports`](internal_connections_15_targets_three_remote_ports.yaral)
27. [`outbound_flows_over_512_mib_high_average`](outbound_flows_over_512_mib_high_average.yaral)
28. [`ot_ics_multi_plc_unscheduled_write_fanout`](ot_ics_multi_plc_unscheduled_write_fanout.yaral)
29. [`http_small_sends_to_15_selected_tld_hosts`](http_small_sends_to_15_selected_tld_hosts.yaral)
30. [`successful_logins_four_apps_multiple_ips`](successful_logins_four_apps_multiple_ips.yaral)
31. [`cloud_drive_download_or_sync_50_paths`](cloud_drive_download_or_sync_50_paths.yaral)

32. [Critical vendor log volume](telemetry_critical_log_source_silence.yaral)

The volume rule observes one to four records per vendor over an hour. No raw event exists at zero. Use an independent monitor for zero-volume periods. Emit one marker with the monitored vendor in metadata.vendor_name and SOURCE_SILENCE in metadata.product_event_type or alert directly from that monitor. Keep marker delivery independent of the monitored pipeline. Check normal rates and ingestion latency before enabling.
