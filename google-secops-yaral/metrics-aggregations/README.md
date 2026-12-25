# Google SecOps aggregation rules

[Repository index](../../README.md#complete-rule-index) · [Deployment guide](../../attack/README.md#deployment)

These 32 SIEM-only rules aggregate events in a match window. Open a rule to check its grouping keys, aggregate functions, threshold and suppression settings.

## Before deployment

1. Verify that the source populates grouping fields and event IDs. Keep tenants separate and check whether retransmissions affect counts.
2. Measure normal volumes by host or account across a maintenance cycle. Investigate scheduled jobs before tuning thresholds.
3. Replay events below, at and above each threshold. Test split identities, duplicate events and times just outside the window. Verify the resulting alert fields in SecOps.

## Rules included

1. [`ad_lateral_movement_fan_out_kerberos_ntlm`](ad_lateral_movement_fan_out_kerberos_ntlm.yaral)
2. [`ai_agent_cross_plane_error_to_escalation`](ai_agent_cross_plane_error_to_escalation.yaral)
3. [`auth_high_failure_to_success_ratio_breakin`](auth_high_failure_to_success_ratio_breakin.yaral)
4. [`c2_low_and_slow_periodic_beaconing_stddev`](c2_low_and_slow_periodic_beaconing_stddev.yaral)
5. [`cloud_compute_cryptomining_instance_burst`](cloud_compute_cryptomining_instance_burst.yaral)
6. [`cloud_cross_region_api_spike_anomaly`](cloud_cross_region_api_spike_anomaly.yaral)
7. [`cloud_iam_discovery_enumeration_burst`](cloud_iam_discovery_enumeration_burst.yaral)
8. [`cloud_privilege_escalation_chain_velocity`](cloud_privilege_escalation_chain_velocity.yaral)
9. [`cloud_secrets_bulk_retrieval_burst`](cloud_secrets_bulk_retrieval_burst.yaral)
10. [`cloud_storage_high_volume_egress_exfil`](cloud_storage_high_volume_egress_exfil.yaral)
11. [`email_bec_mass_mailbox_read_send_burst`](email_bec_mass_mailbox_read_send_burst.yaral)
12. [`email_internal_phishing_lateral_fanout`](email_internal_phishing_lateral_fanout.yaral)
13. [`endpoint_infostealer_multi_store_access`](endpoint_infostealer_multi_store_access.yaral)
14. [`endpoint_living_off_the_land_entropy_burst`](endpoint_living_off_the_land_entropy_burst.yaral)
15. [`endpoint_lolbin_execution_burst`](endpoint_lolbin_execution_burst.yaral)
16. [`endpoint_mass_file_directory_spread_ransomware`](endpoint_mass_file_directory_spread_ransomware.yaral)
17. [`endpoint_ransomware_pre_encryption_staging`](endpoint_ransomware_pre_encryption_staging.yaral)
18. [`exfil_asymmetric_outbound_vs_inbound_bytes`](exfil_asymmetric_outbound_vs_inbound_bytes.yaral)
19. [`identity_credential_stuffing_high_failure_volume`](identity_credential_stuffing_high_failure_volume.yaral)
20. [`identity_mfa_fatigue_push_bombing`](identity_mfa_fatigue_push_bombing.yaral)
21. [`identity_oauth_consent_phishing_multi_user_spike`](identity_oauth_consent_phishing_multi_user_spike.yaral)
22. [`identity_password_spray_distinct_accounts`](identity_password_spray_distinct_accounts.yaral)
23. [`k8s_exec_and_secrets_enum_burst`](k8s_exec_and_secrets_enum_burst.yaral)
24. [`k8s_multi_namespace_lateral_traversal`](k8s_multi_namespace_lateral_traversal.yaral)
25. [`linux_automated_discovery_privesc_burst`](linux_automated_discovery_privesc_burst.yaral)
26. [`network_internal_lateral_port_host_scan`](network_internal_lateral_port_host_scan.yaral)
27. [`network_outbound_bytes_exfiltration_volume`](network_outbound_bytes_exfiltration_volume.yaral)
28. [`ot_ics_multi_plc_unscheduled_write_fanout`](ot_ics_multi_plc_unscheduled_write_fanout.yaral)
29. [`proxy_newly_observed_domain_burst_per_host`](proxy_newly_observed_domain_burst_per_host.yaral)
30. [`saas_oauth_cross_app_token_abuse_fanout`](saas_oauth_cross_app_token_abuse_fanout.yaral)
31. [`saas_sharepoint_gdrive_mass_download`](saas_sharepoint_gdrive_mass_download.yaral)

32. [Critical vendor log volume](telemetry_critical_log_source_silence.yaral)

The volume rule observes one to four records per vendor over an hour. No raw event exists at zero. Use an independent monitor for zero-volume periods. Emit one marker with the monitored vendor in metadata.vendor_name and SOURCE_SILENCE in metadata.product_event_type or alert directly from that monitor. Keep marker delivery independent of the monitored pipeline. Check normal rates and ingestion latency before enabling.
