# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-18

### Added

- Event schema documentation for schema version `2026-05-19`: 17 event types, envelope, payloads,
  privacy profiles, and the body format of the `webhook`, `splunk_hec`, `sentinel_log_analytics`
  and `elastic_ecs` connectors.
- Synthetic sample events for every event type in every body format.
- Microsoft Sentinel: ingestion ARM template (custom table `EmpowSecGovernance_CL`, data collection
  endpoint and rule, Logic App relay), content ARM template, workbook, `EmpowSecEvents` parser,
  5 analytic rules and 8 hunting queries.
- Splunk app `empowsec_governance`: JSON field extraction, normalized fields, dashboard, 5 alerts and
  3 reports.
- Elastic: index template, ingest pipeline and 5 Elastic Security detection rules.
- Tools: validator, sample generator, Sentinel template builder and sample sender.
