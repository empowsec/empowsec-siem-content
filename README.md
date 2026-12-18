# EmpowSec SIEM content

Ready-made SIEM content for the events that [EmpowSec](https://empowsec.com) sends to your SIEM:
phishing simulation results, reported e-mails, training, human-risk events, mail gateway
verdicts, changes to the SIEM feed itself and evidence export downloads.

| SIEM | What you get |
| --- | --- |
| Microsoft Sentinel | Ingestion template (custom table, data collection rule, HTTPS relay), workbook, parser function, 10 analytic rules, 10 hunting queries. |
| Splunk | App `empowsec_governance`: JSON field extraction, dashboard, 10 alerts, 5 reports. |
| Elastic | Index template, ingest pipeline, 10 detection rules for Elastic Security. |
| Anything else | The full event schema and synthetic sample events for every event type and body format. |

The detections are the same on every SIEM:

| Detection | Event used | Severity |
| --- | --- | --- |
| Repeat phishing simulation clicker (3 or more simulations in 14 days) | `phishing.clicked` | Medium |
| Reply to a phishing simulation | `phishing.replied` | Low |
| Reported e-mail confirmed as a real threat | `reported_email.reviewed` | Medium |
| Malware sent to several recipients (3 or more within a day) | `mail.message_verdict`, `mail.threat_detection` | Medium |
| Mail gateway could not protect links | `mail.gateway_rewrite_failure` | Medium |
| SIEM feed paused or deleted | `governance.siem_connector_changed` | Medium |
| SIEM connector added or redirected (new endpoint address) | `governance.siem_connector_changed` | Low |
| Governance privacy profile changed | `governance.privacy_profile_changed` | Low |
| Evidence export downloaded via API | `governance.evidence_export_downloaded` | Low |
| No events received for 24 hours | all except `governance.siem_test` | Low |

"Malware sent to several recipients" and "Mail gateway could not protect links" need the EmpowSec
mail gateway. The others watch the feed itself and evidence leaving EmpowSec: someone who pauses
or deletes a connector, points it elsewhere or changes the privacy profile can hide activity from
your SIEM, and an unexpected API credential downloading auditor exports takes your evidence out.
Changes and downloads made through the Company API name the API key or OAuth client that acted
(`actor.type` `api_key` or `oauth_client`, payload `api_credential_name`). A deleted connector
cannot report its own deletion, so "No events received for 24 hours" covers the case where it was
your only connector.

Test events (`governance.siem_test`, sent by "Send test") never trigger a detection and are left out
of the counts; the workbook and the dashboard show them in a panel of their own.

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
- A Company Admin, or a person with the permission "Manage governance SIEM connectors and raw-field
  opt-ins", to create the connector. Prepare the target first (steps per SIEM below), then:

  1. In EmpowSec, go to Email Security > Governance & Reports, tab "SIEM connectors", and click
     "Add connector".
  2. Choose the type (`sentinel_log_analytics`, `splunk_hec`, `elastic_ecs` or `webhook`) and enter
     the endpoint URL (public `https://` only).
  3. Enter the credentials: the token for Splunk HEC and the API key for Elastic (EmpowSec adds the
     `Splunk ` or `ApiKey ` prefix), an optional Authorization value for a webhook or the Sentinel
     relay, and optionally a signing secret. Secrets are stored encrypted and never shown again.
  4. Optionally filter by area (capability), event type or severity.
  5. Click "Send test". A `governance.siem_test` event goes out at once with the headers
     `X-EmpowSec-Governance-Test: true` and `X-EmpowSec-Governance-Delivery: 0`, and the answer of
     your SIEM is shown.

  The privacy profile (`hash_redact`, the default, or `strict_redact`; see `docs/event-schema.md`,
  section 6) is set on the same tab and needs the permission "Manage governance retention, privacy,
  and capability settings".

- Or do the same with the Company API: an EmpowSec Company API key with the `governance.siem:write`
  scope can create, change, pause, resume, test and delete connectors under
  `/api/v1/company/governance/siem-connectors`. Keep the key in an environment variable or a secret
  store:

  ```bash
  curl -X POST https://app.empowsec.com/api/v1/company/governance/siem-connectors \
    -H "Authorization: Bearer $EMPOWSEC_API_KEY" -H "Accept: application/json" \
    -H "Content-Type: application/json" \
    -d "{\"name\": \"Splunk\", \"type\": \"splunk_hec\", \"endpoint_url\": \"$SPLUNK_HEC_URL\", \"token\": \"$SPLUNK_HEC_TOKEN\"}"

  curl -X POST https://app.empowsec.com/api/v1/company/governance/siem-connectors/<id>/test \
    -H "Authorization: Bearer $EMPOWSEC_API_KEY" -H "Accept: application/json"

  curl -H "Authorization: Bearer $EMPOWSEC_API_KEY" -H "Accept: application/json" \
    https://app.empowsec.com/api/v1/company/governance/siem-connectors/health
  ```

  `webhook` and `sentinel_log_analytics` connectors take an optional `authorization_header` instead
  of `token`. Reading connectors and their health needs only `governance:read`. Tests are limited to
  5 per connector per minute and 30 per organization per hour. See `docs/event-schema.md`,
  section 2.1, for every endpoint and scope.

Events are queued the moment they are recorded and normally arrive within seconds. When your SIEM
is unreachable, refuses the credentials or does not know the address (`401`, `403`, `404`, `405`,
`407`, `408`, `429`, `5xx`), the connector waits (2, 4, 8 ... up to 60 minutes) and tries again; no
event is given up until it has failed 6 times. Only an event your SIEM rejects on its own (another
`4xx`, for example a mapping error) is given up at once. "Retry failed" sends failed events again.
See `docs/event-schema.md` for delivery, retries, pausing, headers and every field.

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

3. Optional: test the relay with the samples. The role assignment can take a few minutes to take
   effect; until then the relay answers `503` (EmpowSec retries those).

   ```bash
   export EMPOWSEC_TEST_URL='<relay URL>'
   python tools/send_samples.py sentinel
   ```

   Then, in the workspace: `EmpowSecGovernance_CL | take 20`.

4. Add a "Microsoft Sentinel (relay)" connector in EmpowSec with this URL (no Authorization value
   needed; the `sig=` part is stored encrypted) and click "Send test". The test event appears in
   `EmpowSecGovernance_CL | where EventType == "governance.siem_test"` after the usual ingestion
   delay of a few minutes.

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
4. Optional test with the samples:

   ```bash
   export EMPOWSEC_TEST_URL='https://<your HEC host>:8088/services/collector/event'
   export EMPOWSEC_TEST_AUTHORIZATION='Splunk <HEC token>'
   python tools/send_samples.py splunk_hec
   ```

5. Add a "Splunk HTTP Event Collector" connector in EmpowSec:
   - URL: `https://<your HEC host>:8088/services/collector/event` (Splunk Cloud:
     `https://http-inputs-<stack>.splunkcloud.com/services/collector/event`);
   - token: the HEC token alone (EmpowSec sends `Authorization: Splunk <token>`).

   Click "Send test", then search `` `empowsec_events` event.type="governance.siem_test" ``.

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

3. Optional test with the samples: `EMPOWSEC_TEST_URL=... EMPOWSEC_TEST_AUTHORIZATION=... python tools/send_samples.py elastic_ecs`.
4. Add an "Elastic (ECS)" connector in EmpowSec:
   - URL: `https://<your Elasticsearch>/logs-empowsec.governance-default/_doc`;
   - API key: the `encoded` value from step 2 (EmpowSec sends `Authorization: ApiKey <encoded>`).

   Click "Send test", then search `empowsec.event.type : "governance.siem_test"`.
5. Import the rules in Kibana: Security > Rules > Import rules > `elastic/detection-rules.ndjson`.
   They are imported disabled; enable the ones you want. "No events received for 24 hours" is an
   ES|QL rule and needs Elastic 8.14 or later.

Example searches (KQL in Discover, data view `logs-empowsec.governance-*`):

```
empowsec.event.type : "phishing.clicked"
empowsec.event.type : "reported_email.reviewed" and empowsec.evidence.payload.status : "confirmed_threat"
empowsec.event.capability : "mail_security" and empowsec.event.severity : "critical"
```

## Other SIEMs and webhooks

A `webhook` connector posts the plain event envelope as JSON to any HTTPS endpoint (SOAR, Azure
Function, AWS Lambda URL, n8n, your own collector). `docs/event-schema.md` describes every field and
how to verify the `X-EmpowSec-Signature` header. Drop requests with `X-EmpowSec-Governance-Test: true`
before storing them if you do not want test events in your data.

## Not included

- `syslog_cef` and `s3_jsonl` connector types: they exist in the product but cannot be created and
  do not deliver events, so there is no CEF or S3 content.
- Detections for quarantine releases, credential entry on simulation landing pages, logins or
  administrative changes other than SIEM connectors and the privacy profile: EmpowSec does not send
  these as events.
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

- Questions: support@empowsec.com
- Security issues: see [SECURITY.md](SECURITY.md)
- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT, see [LICENSE](LICENSE). Developed and maintained by EmpowSec Corporation.
