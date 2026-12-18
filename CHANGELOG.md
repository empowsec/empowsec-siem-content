# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added

- Event schema documentation for schema version `2026-05-19`: 21 event types, envelope, payloads,
  privacy profiles, delivery and retry behaviour, request headers, test events, and the body format
  of the `webhook`, `splunk_hec`, `sentinel_log_analytics` and `elastic_ecs` connectors.
- Governance events `governance.siem_connector_changed`, `governance.privacy_profile_changed` and
  `governance.evidence_export_downloaded`, the Company API actors `api_key` and `oauth_client` (with
  `api_credential_name`), and the test event `governance.siem_test` (header `X-EmpowSec-Governance-Test: true`, delivery
  id `0`).
- Self-service setup in the README: connectors created in EmpowSec (Email Security > Governance &
  Reports > SIEM connectors) or through the Company API with the `governance.siem:write` scope.
- Synthetic sample events for every event type in every body format.
- Microsoft Sentinel: ingestion ARM template (custom table `EmpowSecGovernance_CL`, data collection
  endpoint and rule, Logic App relay), content ARM template, workbook, `EmpowSecEvents` parser,
  10 analytic rules and 10 hunting queries.
- Splunk app `empowsec_governance`: JSON field extraction, normalized fields, dashboard, 10 alerts and
  5 reports.
- Elastic: index template, ingest pipeline and 10 Elastic Security detection rules.
- Detections for the SIEM feed itself: connector paused or deleted, connector added or redirected,
  privacy profile changed, no events received for 24 hours, and evidence export downloaded via API.
- Test events are left out of every detection and count, and shown in a panel of their own.
- Tools: validator, sample generator, Sentinel template builder and sample sender.
