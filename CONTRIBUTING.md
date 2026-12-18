# Contributing

Thank you for helping improve the EmpowSec SIEM content. Issues and pull requests are welcome.

## Before you open a pull request

1. Use only fields and event types documented in `docs/event-schema.md`. If you think the schema is
   wrong or incomplete, open an issue instead of changing the schema in your pull request.
2. Keep detections in step: a new or changed detection should exist for Microsoft Sentinel
   (`sentinel/analytic-rules`), Splunk (`splunk/empowsec_governance/default/savedsearches.conf`,
   scheduled) and Elastic (`elastic/detection-rules.ndjson`) with the same name.
3. Queries must work with both privacy profiles (`hash_redact` and `strict_redact`): use the raw key
   and fall back to its `_hash` variant, as the existing queries do.
4. After changing a rule, hunting query, parser or the workbook, rebuild the ARM templates:
   `python tools/build_sentinel.py`.
5. After changing `tools/generate_samples.py`, rebuild the samples: `python tools/generate_samples.py`.
6. Run `python tools/validate.py` and make sure it passes.
7. Use only synthetic data: example.com / example.net / example.org addresses, invented ids. Never
   paste real events, tokens, URLs with signatures or customer data.

## Style

- Sentinel YAML follows the Microsoft Sentinel community format.
- New Sentinel rules and hunting queries need a new lower-case GUID as `id`.
- Write descriptions for the analyst who receives the alert: what happened and what to do next.

## Licensing

By contributing you agree that your contribution is licensed under the MIT License of this
repository.
