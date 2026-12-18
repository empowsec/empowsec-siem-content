# EmpowSec SIEM content

Ready-made SIEM content for the events that [EmpowSec](https://empowsec.com) sends to your SIEM:
phishing simulation results, reported e-mails, training, human-risk events and mail gateway
verdicts.

| SIEM | What you get |
| --- | --- |
| Microsoft Sentinel | Ingestion template (custom table, data collection rule, HTTPS relay), workbook, parser function, 5 analytic rules, 8 hunting queries. |
| Splunk | App `empowsec_governance`: JSON field extraction, dashboard, 5 alerts, 3 reports. |
| Elastic | Index template, ingest pipeline, 5 detection rules for Elastic Security. |
| Anything else | The full event schema and synthetic sample events for every event type and body format. |

The detections are the same on every SIEM:

| Detection | Event used | Severity |
| --- | --- | --- |
| Repeat phishing simulation clicker (3 or more simulations in 14 days) | `phishing.clicked` | Medium |
| Reply to a phishing simulation | `phishing.replied` | Low |
| Reported e-mail confirmed as a real threat | `reported_email.reviewed` | Medium |
| Malware sent to several recipients (3 or more within a day) | `mail.message_verdict`, `mail.threat_detection` | Medium |
| Mail gateway could not protect links | `mail.gateway_rewrite_failure` | Medium |

The last two need the EmpowSec mail gateway.

## Contents

```
docs/event-schema.md        every event type and field, and how events arrive at each SIEM
samples/                    synthetic events in every body format (webhook, splunk_hec, sentinel, elastic_ecs)
sentinel/                   Microsoft Sentinel: deploy/ (ARM templates), workbooks/, analytic-rules/,
                            hunting-queries/, parsers/
splunk/empowsec_governance/ Splunk app
elastic/                    Elasticsearch index template, ingest pipeline, Elastic Security rules
tools/                      validator, sample generator, Sentinel template builder, sample sender
```

## Prerequisites

- An EmpowSec organization with Email Security. SIEM connectors are part of EmpowSec governance,
  which comes with Email Security.
- A SIEM connector for your organization. Connectors are set up by EmpowSec support: write to
  support@empowsec.com with
  - the connector type: `sentinel_log_analytics`, `splunk_hec`, `elastic_ecs` or `webhook`;
  - the endpoint URL (public `https://`; see the steps for your SIEM below);
  - the authorization value the endpoint expects, if any (send it through a secure channel that
    support gives you, never by plain e-mail);
  - optionally: a signing secret, filters (capabilities, event types, severities) and the privacy
    profile (`hash_redact`, the default, or `strict_redact`; see `docs/event-schema.md`, section 6).
- To check connector health through the API: an EmpowSec Company API key with the `governance:read`
  ability (`governance:write` for the configuration check):

  ```bash
  curl -H "Authorization: Bearer $EMPOWSEC_API_KEY" -H "Accept: application/json" \
    https://app.empowsec.com/api/v1/company/governance/siem-connectors/health
  ```

  The response lists each connector with its delivery state, last delivery, and pending and failed
  deliveries. `POST /api/v1/company/governance/siem-connectors/{id}/test` checks the connector's
  configuration (endpoint present and an allowed public HTTPS URL); it does not send an event. To
  test your endpoint end to end, use `tools/send_samples.py` (below).

Events arrive about 5 to 10 minutes after they happen. See `docs/event-schema.md` for delivery,
retries, headers and every field.

## Microsoft Sentinel

Azure Monitor accepts custom logs only through the Logs Ingestion API, which needs an Entra ID token.
The ingestion template therefore deploys a small relay: a Logic App with a managed identity that
receives each event from EmpowSec and forwards it to a data collection rule, which writes the custom
table `EmpowSecGovernance_CL`.

You need: a Log Analytics workspace with Microsoft Sentinel, and Owner (or Contributor plus User
Access Administrator) on its resource group, because the template assigns a role to the Logic App.

1. Deploy the ingestion template into the resource group of the workspace:

   [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fempowsec%2Fempowsec-siem-content%2Fmain%2Fsentinel%2Fdeploy%2Fazuredeploy-ingestion.json)

   or with the Azure CLI:

   ```bash
   az deployment group create --resource-group <resource-group> \
     --template-file sentinel/deploy/azuredeploy-ingestion.json \
     --parameters workspaceName=<workspace>
   ```

2. Get the relay URL. In the Azure portal: Logic App `empowsec-governance-relay` > Logic app
   designer > "When a HTTP request is received" > HTTP URL. Or:

   ```bash
   az rest --method post --query value -o tsv --uri \
     "https://management.azure.com/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.Logic/workflows/empowsec-governance-relay/triggers/manual/listCallbackUrl?api-version=2019-05-01"
   ```

   The URL contains a signature (`sig=`) and is a secret. Anyone with it can write to the table.
   To revoke it, regenerate the Logic App's access keys and give EmpowSec the new URL.

3. Ask EmpowSec support for a `sentinel_log_analytics` connector with this URL (no authorization
   value needed).

4. Optional: test before EmpowSec connects. The role assignment can take a few minutes to take
   effect; until then the relay answers `503` (EmpowSec retries those).

   ```bash
   export EMPOWSEC_TEST_URL='<relay URL>'
   python tools/send_samples.py sentinel
   ```

   Then, in the workspace: `EmpowSecGovernance_CL | take 20`.

5. Deploy the content: workbook, `EmpowSecEvents` function, hunting queries and analytic rules.
   Deploy it after step 1, because Sentinel checks that the table exists when it creates the rules.

   [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fempowsec%2Fempowsec-siem-content%2Fmain%2Fsentinel%2Fdeploy%2Fazuredeploy-content.json)

   ```bash
   az deployment group create --resource-group <resource-group> \
     --template-file sentinel/deploy/azuredeploy-content.json \
     --parameters workspaceName=<workspace> enableAnalyticRules=true
   ```

Files: `sentinel/analytic-rules/*.yaml` and `sentinel/hunting-queries/*.yaml` use the Microsoft
Sentinel community format; `sentinel/parsers/EmpowSecEvents.yaml` is the parser function
(deduplicated events plus normalized columns such as `UserKey`, `AttemptKey`, `Verdict`). The ARM
templates in `sentinel/deploy/` are built from these files by `tools/build_sentinel.py`.

Two hunting queries join EmpowSec data with other Microsoft data by hashing addresses the way
EmpowSec does: "Other recipients of a confirmed reported threat" (Defender for Office 365
`EmailEvents`) and "Mail gateway threats per directory user" (`IdentityInfo`).

## Splunk

1. Create an HTTP Event Collector token (Settings > Data inputs > HTTP Event Collector) that writes
   to an index of your choice, for example `empowsec`. EmpowSec sets `source=empowsec:governance`
   and `sourcetype=_json` on every event.
2. Install the app: copy `splunk/empowsec_governance` to `$SPLUNK_HOME/etc/apps/` on your search
   heads and restart Splunk, or package it and install it through Apps > Manage Apps:

   ```bash
   tar -czf empowsec_governance.tgz -C splunk empowsec_governance
   ```

   On Splunk Cloud, upload the package as a private app.
3. If your index is not `empowsec`, edit the macro `empowsec_events` (Settings > Advanced search >
   Search macros).
4. Ask EmpowSec support for a `splunk_hec` connector with:
   - URL: `https://<your HEC host>:8088/services/collector/event` (Splunk Cloud:
     `https://http-inputs-<stack>.splunkcloud.com/services/collector/event`);
   - authorization value: `Splunk <HEC token>`.
5. Optional test:

   ```bash
   export EMPOWSEC_TEST_URL='https://<your HEC host>:8088/services/collector/event'
   export EMPOWSEC_TEST_AUTHORIZATION='Splunk <HEC token>'
   python tools/send_samples.py splunk_hec
   ```

6. Open the dashboard "EmpowSec security awareness and e-mail security" in the app, then enable the
   alerts you want under Settings > Searches, reports, and alerts (they ship disabled).

The app extracts the JSON fields at search time for `source=empowsec:governance` and adds normalized
fields that work with both privacy profiles: `empowsec_user`, `empowsec_attempt`,
`empowsec_campaign`, `empowsec_report`, `empowsec_recipient`, `empowsec_recipient_domain`,
`empowsec_sender_domain` and more (see `default/props.conf`).

## Elastic

Requires Elasticsearch 8.x reachable over public HTTPS (for example Elastic Cloud) and, for the
rules, Elastic Security.

1. Install the ingest pipeline and the index template (Kibana Dev Tools, or curl with an API key
   that may manage pipelines and templates):

   ```bash
   curl -X PUT "$ES_URL/_ingest/pipeline/empowsec-governance" \
     -H "Authorization: ApiKey $ES_ADMIN_API_KEY" -H "Content-Type: application/json" \
     --data-binary @elastic/ingest-pipeline.json
   curl -X PUT "$ES_URL/_index_template/logs-empowsec.governance" \
     -H "Authorization: ApiKey $ES_ADMIN_API_KEY" -H "Content-Type: application/json" \
     --data-binary @elastic/index-template.json
   ```

   The template maps `event.severity` as a keyword (EmpowSec sends `info`, `warning`, `critical`)
   and the event payload as a `flattened` field, so every event type indexes without mapping
   conflicts. The pipeline adds `empowsec_keys.*` fields that work with both privacy profiles.
2. Create an API key that can only write EmpowSec events:

   ```
   POST /_security/api_key
   {
     "name": "empowsec-connector",
     "role_descriptors": {
       "empowsec_writer": {
         "index": [{ "names": ["logs-empowsec.governance-*"], "privileges": ["create_doc", "auto_configure"] }]
       }
     }
   }
   ```

3. Ask EmpowSec support for an `elastic_ecs` connector with:
   - URL: `https://<your Elasticsearch>/logs-empowsec.governance-default/_doc`;
   - authorization value: `ApiKey <encoded>` (the `encoded` value from step 2).
4. Optional test: `EMPOWSEC_TEST_URL=... EMPOWSEC_TEST_AUTHORIZATION=... python tools/send_samples.py elastic_ecs`.
5. Import the rules in Kibana: Security > Rules > Import rules > `elastic/detection-rules.ndjson`.
   They are imported disabled; enable the ones you want.

Example searches (KQL in Discover, data view `logs-empowsec.governance-*`):

```
empowsec.event.type : "phishing.clicked"
empowsec.event.type : "reported_email.reviewed" and empowsec.evidence.payload.status : "confirmed_threat"
empowsec.event.capability : "mail_security" and empowsec.event.severity : "critical"
```

## Other SIEMs and webhooks

A `webhook` connector posts the plain event envelope as JSON to any HTTPS endpoint (SOAR, Azure
Function, AWS Lambda URL, n8n, your own collector). `docs/event-schema.md` describes every field and
how to verify the `X-EmpowSec-Signature` header.

## Not included

- `syslog_cef` and `s3_jsonl` connector types: they exist in the product but do not deliver events
  today, so there is no CEF or S3 content.
- Detections for quarantine releases, credential entry on simulation landing pages, logins or
  administrative changes: EmpowSec does not send these as events.
- Kibana dashboards.

## Validate and build

Python 3.9 or newer, standard library only:

```bash
python tools/validate.py            # parse every file, check every field and event type against the schema
python tools/generate_samples.py    # rebuild samples/ after changing the generator
python tools/build_sentinel.py      # rebuild sentinel/deploy/ after changing rules, queries, parser or workbook
```

The validator checks that every JSON, NDJSON, YAML, XML and Splunk `.conf` file parses; that the
samples and the Sentinel templates are up to date; that every sample, query, rule, dashboard,
workbook, field extraction, index template and pipeline only uses fields and event types listed in
`docs/event-schema.md`; and that every detection exists for Sentinel, Splunk and Elastic. It runs in
GitHub Actions on every push and pull request.

## Support and security

- Questions and connector setup: support@empowsec.com
- Security issues: see [SECURITY.md](SECURITY.md)
- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT, see [LICENSE](LICENSE). Developed and maintained by EmpowSec Corporation.
