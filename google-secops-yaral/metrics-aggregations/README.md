# Google SecOps Metrics-Based (Aggregation) YARA-L 2.0 Rules

20 aggregation-driven YARA-L 2.0 rules using `match` windows, `outcome` aggregate functions (`count`, `count_distinct`, `sum`, `avg`, `min`, `max`, `array_distinct`), and `condition` thresholds on outcome variables.

## Rules Included
1. `identity_password_spray_distinct_accounts.yaral`
2. `identity_credential_stuffing_high_failure_volume.yaral`
3. `identity_mfa_fatigue_push_bombing.yaral`
4. `identity_oauth_consent_phishing_multi_user_spike.yaral`
5. `identity_multi_country_token_replay_anomaly.yaral`
6. `cloud_iam_discovery_enumeration_burst.yaral`
7. `cloud_compute_cryptomining_instance_burst.yaral`
8. `cloud_storage_high_volume_egress_exfil.yaral`
9. `cloud_secrets_bulk_retrieval_burst.yaral`
10. `saas_sharepoint_gdrive_mass_download.yaral`
11. `endpoint_lolbin_execution_burst.yaral`
12. `endpoint_ransomware_pre_encryption_staging.yaral`
13. `endpoint_infostealer_multi_store_access.yaral`
14. `linux_automated_discovery_privesc_burst.yaral`
15. `k8s_exec_and_secrets_enum_burst.yaral`
16. `network_outbound_bytes_exfiltration_volume.yaral`
17. `network_internal_lateral_port_host_scan.yaral`
18. `dns_tunneling_long_label_query_volume.yaral`
19. `proxy_high_volume_http_post_exfil.yaral`
20. `email_bec_mass_mailbox_read_send_burst.yaral`
