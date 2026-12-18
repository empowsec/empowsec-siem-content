# EmpowSec governance event schema

This document describes the events that the EmpowSec SIEM connectors deliver to your SIEM: every
event type, every field, its type, and how the event looks when it arrives at each connector type.

Schema name: `empowsec.governance.evidence`. Schema version: `2026-05-19` (sent in `schema.version`).

The tables in this file are machine-read by `tools/validate.py`: every field a query, rule, dashboard
or sample in this repository uses must be listed here. The `<!-- ... -->` markers above the tables tell
the validator what each table describes. Keep them when you edit the file.

- [1. How events are delivered](#1-how-events-are-delivered)
- [2. Connector types](#2-connector-types)
- [3. The event envelope](#3-the-event-envelope)
- [4. Event types](#4-event-types)
- [5. Payload fields per event type](#5-payload-fields-per-event-type)
- [6. Privacy profiles and hashed fields](#6-privacy-profiles-and-hashed-fields)
- [7. How the envelope arrives at each SIEM](#7-how-the-envelope-arrives-at-each-siem)
- [8. Values you will see](#8-values-you-will-see)
- [9. Practical notes for queries](#9-practical-notes-for-queries)

## 1. How events are delivered

- One event per HTTPS `POST`, body `Content-Type: application/json`.
- The endpoint must be a public `https://` URL. Private, local and internal addresses are refused when
  the connector is saved and again before every send. A redirect is not followed.
- Events are queued per connector the moment they are recorded and normally arrive within seconds.
  Each connector sends one request at a time, so a slow or unreachable SIEM never holds up another
  connector. Order is not guaranteed.
- An event can arrive more than once (a retry after a lost answer). Deduplicate on `event.id`.
- Request timeout: 10 seconds (3 seconds to connect); 5 seconds for a test event.

What happens with each answer:

| Answer | The event | The connector |
| --- | --- | --- |
| `2xx` | Delivered. | Healthy; any wait is cleared. |
| Timeout, connection or TLS error, `5xx`, `401`, `403`, `404`, `405`, `407`, `408`, `429` | Tried again later. | Waits 2, 4, 8, 16, 32, then 60 minutes between tries (growing with each failure in a row). Queued events wait without using up their attempts. |
| `409`, `425` | Tried again later (2, 4, 8, 16, 32 minutes). | Keeps sending the other events. |
| Any other `4xx` (for example `400`, `413`, `422`) | Not tried again (dead letter). | Keeps sending the other events. |

- An event is tried at most 6 times; after the sixth failed try it becomes a dead letter. A wrong
  credential or address (`401`, `403`, `404`, `405`, `407`) therefore does not lose events: fix the
  connector within the retry window and they go out.
- Saving a new endpoint URL, token, Authorization value or signing secret, or a passing test, ends
  the wait and sends the queue at once. "Retry failed" (or the API) sends failed and dead-lettered events again with a
  fresh set of attempts, as long as their evidence is still kept (retention, 90 days by default).
- Pausing a connector stops sending. Events already queued for it stay queued and go out when it is
  resumed; events recorded while it is paused are not queued for it.
- Deleting a connector drops every event it has not received yet.

Request headers:

| Header | Value |
| --- | --- |
| `Content-Type` | `application/json` |
| `X-EmpowSec-Governance-Delivery` | Numeric id of this delivery (stable across retries of the same event to the same connector). `0` for a test event. |
| `X-EmpowSec-Governance-Event` | The event type, for example `phishing.clicked`. |
| `Idempotency-Key` | 64-character hex string, stable across retries of the same event to the same connector. |
| `X-EmpowSec-Governance-Test` | `true`, only on a test event (`governance.siem_test`). |
| `X-EmpowSec-Signature` | `sha256=<hex HMAC-SHA256 of the raw request body>`, only when the connector has a signing secret. |
| `Authorization` | `Splunk <token>` for Splunk HEC, `ApiKey <key>` for Elastic, or the optional Authorization value of a webhook or Sentinel relay connector, exactly as entered. |

Verifying the signature (webhook receivers): compute HMAC-SHA256 over the raw body bytes with the
signing secret and compare it, in constant time, with the hex value after `sha256=`. Python:

```python
import hashlib, hmac

def is_valid(raw_body: bytes, header_value: str, secret: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header_value or "")
```

### Test events

"Send test" on a connector (or `POST /api/v1/company/governance/siem-connectors/{id}/test`) sends one
`governance.siem_test` event right away, in exactly the format, headers and signature of a real event,
plus `X-EmpowSec-Governance-Test: true` and `X-EmpowSec-Governance-Delivery: 0`. A test event is not
stored as evidence, not queued, not retried and not subject to the connector's filters. The answer is
shown in EmpowSec; the API returns it with `status` (the HTTP status, or `null` when there was no
answer or nothing was sent) and `error_code`: `null` when it passed, `NOT_SENT` when EmpowSec refused
to send (for example an address it does not allow), `NO_RESPONSE` or `HTTP_ERROR`. Every test is also
recorded as a `governance.siem_connector_changed` event with action `tested`. The content in this
repository leaves test events out of its detections and shows them separately.

## 2. Connector types

Connectors are set up by your organization in EmpowSec (Email Security > Governance & Reports >
SIEM connectors) or through the Company API (section 2.1).

| Connector type | Name in EmpowSec | Body | Typical target |
| --- | --- | --- | --- |
| `webhook` | HTTPS webhook | The envelope (section 3) as JSON. | Any HTTPS receiver: SOAR, Logic App, Azure Function, Lambda URL, n8n, a custom collector. |
| `splunk_hec` | Splunk HTTP Event Collector | Splunk HEC event JSON (section 7.1). | Splunk HTTP Event Collector, `/services/collector/event`. |
| `sentinel_log_analytics` | Microsoft Sentinel (relay) | The envelope plus `TimeGenerated`, `EventType`, `CompanyId` (section 7.2). | An HTTPS relay into Azure Monitor (this repository ships one, see `sentinel/`). |
| `elastic_ecs` | Elastic (ECS) | ECS-style document with the envelope under `empowsec` (section 7.3). | Elasticsearch `POST /<data stream>/_doc`. |

The product also defines `syslog_cef` and `s3_jsonl`; they cannot be created and deliver nothing, so
this repository has no content for them.

Every connector can filter what it receives by capability, event type and severity. An empty filter
means everything; an event is sent when it matches every filter that is set.

### 2.1 Managing connectors

- In EmpowSec: Company Admins, or people with the permission "Manage governance SIEM connectors and
  raw-field opt-ins". The page needs Email Security on your plan.
- Company API, base `https://app.empowsec.com/api/v1/company`:

| Method and path | Scope (API key ability) |
| --- | --- |
| `GET /governance/siem-connectors`, `GET /governance/siem-connectors/{id}`, `GET /governance/siem-connectors/{id}/deliveries` | `governance:read`, `mail_security.governance:read` or `governance.siem:write` |
| `POST /governance/siem-connectors`, `PATCH` and `DELETE /governance/siem-connectors/{id}` | `governance.siem:write` |
| `POST /governance/siem-connectors/{id}/pause`, `.../resume`, `.../deliveries/retry`, `.../deliveries/{delivery}/retry` | `governance.siem:write` |
| `POST /governance/siem-connectors/{id}/test` | `governance.siem:write`, `governance:write` or `mail_security.governance:write` |
| `GET /governance/siem-connectors/health` | `governance:read` or `mail_security.governance:read` |

An organization can have at most 10 connectors. The endpoint address and the secrets (token,
Authorization value, signing secret) are stored encrypted and are write-only: EmpowSec shows only
the scheme, host and port of the address. Changing the address requires a saved token or Authorization value to be
entered again (or removed), so a saved secret is never sent to a new host. The full API description (OpenAPI) is linked from
`https://www.empowsec.com/docs`.

## 3. The event envelope

All connector types carry this envelope. `webhook` sends exactly this object; the other types wrap
it or add to it (section 7). Timestamps are ISO 8601 in UTC with microseconds, for example
`2026-12-18T09:15:02.000000Z`.

<!-- fields:canonical -->
| Field | Type | Description |
| --- | --- | --- |
| `schema` | object | Schema identification. |
| `schema.name` | string | Always `empowsec.governance.evidence`. |
| `schema.version` | string | Schema version, currently `2026-05-19`. |
| `schema.profile` | string or null | Output profile of the connector: `empowsec_json`, `splunk_hec`, `sentinel` or `elastic_ecs`. |
| `tenant` | object | Your organization. |
| `tenant.company_id` | integer | Your EmpowSec organization id. |
| `event` | object | What happened. |
| `event.id` | string | Unique event id (26-character ULID). Use it to deduplicate. |
| `event.type` | string | Event type, see section 4. |
| `event.capability` | string | `phishing`, `training`, `risk`, `mail_security` or `governance`. |
| `event.source` | string | `phishing`, `reported_email`, `training`, `risk`, `mail_gateway` or `governance`. |
| `event.severity` | string | `info`, `warning` or `critical`. |
| `event.occurred_at` | string (date-time) | When it happened, see section 4 for the timestamp used per event type. |
| `event.ingested_at` | string (date-time) | When EmpowSec recorded the event. |
| `event.idempotency_key` | string | 64-character hex string; identical for repeats of the same underlying change. |
| `actor` | object | Who or what caused the event. |
| `actor.type` | string | `user`, `system`, `api_key` (a Company API key) or `oauth_client` (a Company API OAuth client). |
| `actor.id` | string or null | For `user`: the EmpowSec user id. For `system`: `phishing_campaign` or `mail_gateway`. For `api_key`: the id of the API key (never the key itself). For `oauth_client`: the public client ID. `null` under the `strict_redact` profile, and for a test event sent through the API. |
| `actor.email_hash` | string or null | SHA-256 of the actor's lower-cased e-mail address. Set for the governance events (`governance.siem_connector_changed`, `governance.privacy_profile_changed`, `governance.evidence_export_downloaded`) when a person acted, in both privacy profiles; `null` for API keys, OAuth clients and all other event types. |
| `resource` | object | The object the event is about. |
| `resource.type` | string | `phishing_campaign`, `phishing_attempt`, `reported_email`, `assignment`, `risk_event`, `mail_message_recipient`, `mail_quarantine_item`, `mail_gateway_domain_config`, `governance_siem_connector`, `governance_evidence_export` or `company_governance_setting`. |
| `resource.id` | string or null | Id of that object as a string. `null` under the `strict_redact` profile and for `company_governance_setting`. |
| `resource.key_hash` | string or null | SHA-256 of an external key of the object (mail events only, see section 5.4). `null` otherwise. |
| `resource.attributes` | object or array | Extra attributes (mail events only, section 5.4). An empty array `[]` when there are none. |
| `evidence` | object | The event details. |
| `evidence.payload_hash` | string | SHA-256 fingerprint of the payload as recorded. |
| `evidence.payload` | object | Event-specific fields, see section 5. |
| `privacy` | object | Privacy information. |
| `privacy.redaction_profile` | string | `hash_redact` (default) or `strict_redact`, see section 6. |
| `privacy.raw_field_families` | array of strings | Raw field families the connector is allowed to receive. Usually empty. |
| `privacy.full_message_exported` | boolean | Always `false`: message bodies are never exported. |
| `privacy.attachment_contents_exported` | boolean | Always `false`: attachment contents are never exported. |

What is never in an event: message bodies, headers, attachment contents, clear-text e-mail
addresses, subjects, names of people. E-mail addresses, subjects and message ids appear only as
SHA-256 hashes (section 6).

## 4. Event types

`occurred_at` is the moment listed in the last column. For phishing attempt events it is the most
significant interaction recorded on the attempt so far, so use the matching payload timestamp (for
example `evidence.payload.clicked_at`) when you need the exact moment of a click or report.

<!-- event-types -->
| Event type | Capability | Source | Severity | Actor | `resource.type` | When it is sent / `occurred_at` |
| --- | --- | --- | --- | --- | --- | --- |
| `phishing.campaign_launched` | phishing | phishing | info | system `phishing_campaign` | `phishing_campaign` | A simulation campaign starts sending. Scheduled start, else creation time. |
| `phishing.delivery` | phishing | phishing | info | user | `phishing_attempt` | A simulation was sent to a person. Latest interaction time (see above), else sent time. |
| `phishing.opened` | phishing | phishing | info | user | `phishing_attempt` | The person opened the simulation. |
| `phishing.clicked` | phishing | phishing | warning | user | `phishing_attempt` | The person clicked the simulated link (e-mail or SMS) or pressed a key in a voice simulation. |
| `phishing.replied` | phishing | phishing | warning | user | `phishing_attempt` | The person replied to the simulation. |
| `phishing.reported` | phishing | phishing | info | user | `phishing_attempt` | The person reported the simulation as phishing. |
| `reported_email.reviewed` | phishing | reported_email | warning for `confirmed_threat` and `confirmed_spam`, else info | user (the reviewer) | `reported_email` | An e-mail reported by an employee was reviewed (and again whenever a reviewed report changes). Review time. |
| `training.assignment_assigned` | training | training | info | user | `assignment` | A course was assigned. |
| `training.assignment_completed` | training | training | info | user | `assignment` | The course was completed. Completion time. |
| `training.assignment_overdue` | training | training | warning | user | `assignment` | The assignment became overdue. |
| `training.assignment_exempted` | training | training | info | user | `assignment` | The person was exempted from the assignment. |
| `training.assignment_escalated` | training | training | warning | user | `assignment` | The overdue assignment was escalated. Escalation time. |
| `risk.event_created` | risk | risk | warning for `negative` risk events, else info | user | `risk_event` | A human-risk event was recorded for a person. |
| `mail.message_verdict` | mail_security | mail_gateway | critical (virus or blocked), warning (rejected or quarantined), else info | system `mail_gateway` | `mail_message_recipient` | The mail gateway reported a verdict or a delivery update for one recipient of a message. Scan time, else receive time. |
| `mail.threat_detection` | mail_security | mail_gateway | as `mail.message_verdict` | system `mail_gateway` | `mail_message_recipient` | The gateway reported the result of an in-depth threat analysis (detonation) for one recipient. |
| `mail.quarantine_held` | mail_security | mail_gateway | as `mail.message_verdict` | system `mail_gateway` | `mail_quarantine_item` | A message for one recipient is held in quarantine. Sent together with the verdict event. Hold time. |
| `mail.gateway_rewrite_failure` | mail_security | mail_gateway | warning | system `mail_gateway` | `mail_gateway_domain_config` | The gateway could not rewrite the links of a message (link protection not applied) for a recipient domain. |
| `governance.siem_connector_changed` | governance | governance | warning for `paused` and `deleted`, else info | user, `api_key` or `oauth_client` | `governance_siem_connector` | A SIEM connector was created, updated, paused, resumed, tested or deleted, or its failed deliveries were sent again. Time of the change. |
| `governance.privacy_profile_changed` | governance | governance | warning | user | `company_governance_setting` | The organization's privacy profile changed. Recorded with the new profile. Time of the change. |
| `governance.evidence_export_downloaded` | governance | governance | info | user, `api_key` or `oauth_client` | `governance_evidence_export` | An auditor evidence export was downloaded, in EmpowSec or through the Company API. Time of the download. |
| `governance.siem_test` | governance | governance | info | user | `governance_siem_connector` | Test event sent to one connector on request (section 1, "Test events"). Never stored, never filtered. Time it was sent. |

Mail events are only sent for organizations that use the EmpowSec mail gateway. Phishing, training
and risk events are sent for every organization with a SIEM connector.

Who receives the connector change events: every connector of the organization that is active at
that moment receives them (subject to its filters), including the connector that changed. A paused connector receives its own
`paused` event only when it is resumed (it is queued before the pause takes effect). A deleted
connector never receives its own `deleted` event, because its undelivered events are dropped; only
your other connectors see it. To notice a single connector being removed, also watch for the feed
going quiet (the content in this repository includes such a check).

The product also defines `governance.siem_raw_opt_in_changed` (capability `governance`), which is
not sent today. Content in this repository does not depend on it.

Not available as events (so this repository has no detections for them): quarantine releases and
deletions, credential entry on simulation landing pages, logins, and administrative changes other
than SIEM connectors, the privacy profile and evidence export downloads.

## 5. Payload fields per event type

`evidence.payload` differs by event type. The field names below are the keys inside
`evidence.payload` (in Splunk: `evidence.payload.<key>`, in Sentinel: `Payload.<key>`, in Elastic:
`empowsec.evidence.payload.<key>`). Under the `strict_redact` profile some keys are renamed, see
section 6.

### 5.1 Phishing simulations

<!-- payload:phishing.campaign_launched -->
| Key | Type | Description |
| --- | --- | --- |
| `campaign_id` | integer | Campaign id. |
| `template_id` | integer or null | Simulation template id. |
| `status` | string | Campaign status when it starts sending: `processing` or `sending`. |
| `scheduled_at` | string (date-time) or null | Scheduled start. |
| `completed_at` | string (date-time) or null | Completion time (normally `null` at launch). |
| `sent_count` | integer | Messages sent so far. |
| `open_count` | integer | Opens so far. |
| `click_count` | integer | Clicks so far. |
| `report_count` | integer | Reports so far. |

<!-- payload:phishing.delivery,phishing.opened,phishing.clicked,phishing.replied,phishing.reported -->
| Key | Type | Description |
| --- | --- | --- |
| `attempt_id` | integer | Id of this person's simulation attempt. One attempt per person per campaign send. |
| `campaign_id` | integer | Campaign id. |
| `user_id` | integer | EmpowSec user id of the person. |
| `status` | string | Attempt status, for example `sent`, `delivered`, `opened`, `clicked`, `reported`, `replied`. |
| `is_opened` | boolean | Opened so far. |
| `is_clicked` | boolean | Clicked so far. |
| `is_reported` | boolean | Reported so far. |
| `is_replied` | boolean | Replied so far. |
| `sent_at` | string (date-time) or null | Sent time. |
| `opened_at` | string (date-time) or null | First open. |
| `clicked_at` | string (date-time) or null | First click. |
| `reported_at` | string (date-time) or null | Report time. |
| `replied_at` | string (date-time) or null | Reply time. |
| `message_id_hash` | string or null | SHA-256 of the simulation's message id. |

### 5.2 Reported e-mails

<!-- payload:reported_email.reviewed -->
| Key | Type | Description |
| --- | --- | --- |
| `reported_email_id` | integer | Id of the report. |
| `user_id` | integer or null | EmpowSec user id of the person who reported it. |
| `classification` | string | What the reporter chose, for example `phishing`, `spam` or `suspicious`. |
| `status` | string | Review result: `reviewed`, `false_positive`, `confirmed_threat`, `confirmed_spam` (or `pending_review`). |
| `reporter_email_hash` | string or null | SHA-256 of the reporter's lower-cased e-mail address. |
| `sender_email_hash` | string or null | SHA-256 of the reported message's lower-cased sender address. |
| `subject_hash` | string or null | SHA-256 of the reported message's subject (trimmed, case kept). |
| `reviewed_by` | integer or null | EmpowSec user id of the reviewer. |
| `reviewed_at` | string (date-time) | Review time. |

### 5.3 Training and risk

<!-- payload:training.assignment_assigned,training.assignment_completed,training.assignment_overdue,training.assignment_exempted,training.assignment_escalated -->
| Key | Type | Description |
| --- | --- | --- |
| `assignment_id` | integer | Assignment id. |
| `course_id` | integer | Course id. |
| `user_id` | integer | EmpowSec user id of the learner. |
| `status` | string | `assigned`, `in_progress`, `completed`, `overdue` or `escalated`. |
| `trigger_type` | string | Why it was assigned, for example `manual`. |
| `due_at` | string (date-time) or null | Due date. |
| `completed_at` | string (date-time) or null | Completion time. |
| `valid_until` | string (date-time) or null | When a completed course must be repeated. |
| `is_exempt` | boolean | The learner is exempt. |
| `escalated_at` | string (date-time) or null | Escalation time. |

<!-- payload:risk.event_created -->
| Key | Type | Description |
| --- | --- | --- |
| `risk_event_id` | integer | Risk event id. |
| `user_id` | integer | EmpowSec user id of the person. |
| `event_type` | string | Kind of risk event, see section 8. |
| `category` | string | `negative` (raises risk) or `positive` (lowers risk). |
| `base_points` | number | Weight of this event at the time it was recorded. |
| `half_life_days` | number | How quickly the weight fades, in days. |
| `source_type` | string or null | What produced the risk event (for example a phishing attempt or an assignment). |
| `source_id` | integer or null | Id of that source. |

### 5.4 Mail gateway

<!-- payload:mail.message_verdict,mail.threat_detection,mail.quarantine_held -->
| Key | Type | Description |
| --- | --- | --- |
| `gateway_event_id` | string or null | Id of the gateway report this event came from. |
| `mail_message_id` | integer | EmpowSec id of the message. |
| `mail_message_recipient_id` | integer | EmpowSec id of this recipient of the message. |
| `gateway_message_id_hash` | string or null | SHA-256 of the gateway's queue id for the message. |
| `rfc_message_id_hash` | string or null | SHA-256 of the message's `Message-ID` header value. |
| `sender_domain` | string or null | Sender domain. |
| `subject_hash` | string or null | SHA-256 of the subject. |
| `recipient_email_hash` | string or null | SHA-256 of the recipient's lower-cased e-mail address. |
| `recipient_domain` | string | Your domain that received the message. |
| `verdict` | string | `delivered`, `tagged`, `quarantined`, `rejected`, `blocked` or `deferred`. |
| `delivery_status` | string or null | `pending`, `delivered`, `bounced`, `deferred`, `rejected` or `quarantined`. |
| `threat_category` | string or null | For example `spam`, `virus`, `attachment`, `policy` or `bulk`; `null` for clean mail. |
| `spam_score` | number or null | Spam score of the scan. |
| `rule_hits` | array or object | Names of the filter rules that matched (a list, or an object keyed by rule name). Treat as dynamic. |
| `policy_rule_id` | integer or null | Id of your mail policy rule that applied, if any. |
| `policy_rule_action` | string or null | Action of that policy rule, for example `allow`, `tag`, `quarantine`, `drop_silent`. |
| `policy_rule_symbol` | string or null | Symbol of that policy rule. |
| `message_size_bytes` | integer or null | Message size. |
| `received_at` | string (date-time) or null | Time the gateway received the message. |
| `scan_finished_at` | string (date-time) or null | Time the scan finished. |

`mail.quarantine_held` carries all keys above plus:

<!-- payload:mail.quarantine_held -->
| Key | Type | Description |
| --- | --- | --- |
| `quarantine_item_id` | integer | EmpowSec id of the quarantine item. |
| `quarantine_type` | string | `spam`, `virus`, `attachment`, `policy` or `bulk`. |
| `quarantine_status` | string | Status when the event was recorded, normally `held`. |
| `content_sha256` | string or null | SHA-256 of the held message file. |
| `content_size_bytes` | integer or null | Size of the held message file. |
| `held_at` | string (date-time) or null | Hold time. |

<!-- payload:mail.gateway_rewrite_failure -->
| Key | Type | Description |
| --- | --- | --- |
| `gateway_event_id` | string or null | Id of the gateway report. |
| `recipient_email_hash` | string or null | SHA-256 of the recipient's lower-cased e-mail address. |
| `recipient_domain` | string | Your domain that received the message. |
| `failure_code` | string or null | Machine-readable reason reported by the gateway. |
| `failure_reason` | string or null | Human-readable reason reported by the gateway. |
| `stage` | string or null | Processing stage that failed. |
| `fail_open` | boolean or null | `true` when the message was delivered without rewritten links. |

`resource.attributes` of the mail events (all other event types send an empty array `[]`):

<!-- attributes:mail.message_verdict,mail.threat_detection -->
| Key | Type | Description |
| --- | --- | --- |
| `mail_message_id` | integer | EmpowSec id of the message. |
| `mail_message_recipient_id` | integer | EmpowSec id of the recipient. |
| `recipient_domain` | string | Your domain that received the message. |

<!-- attributes:mail.quarantine_held -->
| Key | Type | Description |
| --- | --- | --- |
| `mail_message_recipient_id` | integer | EmpowSec id of the recipient. |
| `mail_quarantine_item_id` | integer | EmpowSec id of the quarantine item. |
| `recipient_domain` | string | Your domain that received the message. |

<!-- attributes:mail.gateway_rewrite_failure -->
| Key | Type | Description |
| --- | --- | --- |
| `recipient_domain` | string | Your domain that received the message. |

`resource.key_hash` of the mail events: SHA-256 of the gateway's recipient id (or, when there is
none, of the recipient address as received) for `mail.message_verdict` and `mail.threat_detection`;
of the gateway's quarantine id for `mail.quarantine_held`; of the recipient domain for
`mail.gateway_rewrite_failure`.

Several `mail.message_verdict` events can arrive for one recipient of one message: one for the scan
and more for later delivery updates. Group by `evidence.payload.mail_message_recipient_id` and take
the latest when you need one row per recipient.

### 5.5 Governance

<!-- payload:governance.siem_connector_changed -->
| Key | Type | Description |
| --- | --- | --- |
| `action` | string | `created`, `updated`, `paused`, `resumed`, `tested`, `deleted` or `deliveries_retried`. |
| `connector_id` | integer | Id of the connector. |
| `connector_type` | string | `webhook`, `splunk_hec`, `sentinel_log_analytics` or `elastic_ecs`. |
| `connector_name` | string | Name of the connector as entered in EmpowSec. |
| `changed_fields` | array of strings | For `updated`: the settings that changed, from `name`, `endpoint_url`, `token`, `authorization_header`, `signing_secret`, `filters`. Names only: the endpoint address, tokens and secrets are never in an event. When a token or Authorization value was saved, a new `endpoint_url` comes with `token` or `authorization_header` as well, because EmpowSec never sends a saved secret to a new address. Empty for other actions. |
| `test_result` | string | Only for `tested`: `passed` or `failed`. |
| `http_status` | integer or null | Only for `tested`: the HTTP status the endpoint answered; `null` when there was no answer (not reachable) or the test was not sent (for example an address EmpowSec refuses). |
| `delivery_count` | integer | Only for `deliveries_retried`: how many deliveries were queued again. |
| `api_credential_name` | string | Only when an API key or OAuth client made the change: the name your organization gave it. |

<!-- payload:governance.privacy_profile_changed -->
| Key | Type | Description |
| --- | --- | --- |
| `old_privacy_profile` | string | `hash_redact` or `strict_redact`. |
| `new_privacy_profile` | string | `hash_redact` or `strict_redact`. |

<!-- payload:governance.evidence_export_downloaded -->
| Key | Type | Description |
| --- | --- | --- |
| `export_id` | integer | Id of the export. |
| `export_type` | string | Type of export, today always `auditor_bundle`. |
| `channel` | string | `web` (downloaded in EmpowSec) or `api` (downloaded through the Company API). |
| `checksum_sha256` | string | SHA-256 of the file that was handed out (the `X-EmpowSec-Checksum-SHA256` download header). |
| `event_count` | integer | Number of evidence events in the export. |
| `api_credential_name` | string | Only when an API key or OAuth client downloaded it: the name your organization gave it. |

<!-- payload:governance.siem_test -->
| Key | Type | Description |
| --- | --- | --- |
| `test` | boolean | Always `true`. |
| `connector_type` | string | Type of the connector the test was sent to. |
| `message` | string | A fixed sentence saying that this is a test event and can be ignored. |

## 6. Privacy profiles and hashed fields

All hashes are lower-case hex SHA-256.

- E-mail addresses are lower-cased and trimmed, then hashed. To match an address from your directory,
  hash it the same way: in KQL `hash_sha256(tolower(trim(" ", Address)))`, in SPL
  `sha256(lower(trim(address)))`.
- Other values (subjects, message ids, external keys) are trimmed and hashed without changing case.
- Any payload key that contains `email` always carries a hash (its name ends in `_hash`).

Your organization uses one of two privacy profiles (`privacy.redaction_profile`). It is set in
EmpowSec (Email Security > Governance & Reports > SIEM connectors, permission "Manage governance
retention, privacy, and capability settings"), applies to events recorded from then on, and every
change is sent as `governance.privacy_profile_changed`:

- `hash_redact` (default): ids are sent as numbers, e-mail addresses only as hashes.
- `strict_redact`: in addition, `actor.id` and `resource.id` are `null`, and every payload and
  `resource.attributes` key that holds an id (`id`, `*_id`, `*_by`) or a domain is replaced by
  `<key>_hash` holding SHA-256 of the value as a string (for example `user_id: 52001` becomes
  `user_id_hash: sha256("52001")`). A key whose value is `null` keeps its original name. Queries in
  this repository work with both profiles: they use the raw key and fall back to the `_hash` key.

Keys renamed under `strict_redact`:

<!-- strict_renames -->
| Key | Replaces |
| --- | --- |
| `attempt_id_hash` | `attempt_id` |
| `campaign_id_hash` | `campaign_id` |
| `template_id_hash` | `template_id` |
| `user_id_hash` | `user_id` |
| `reported_email_id_hash` | `reported_email_id` |
| `reviewed_by_hash` | `reviewed_by` |
| `assignment_id_hash` | `assignment_id` |
| `course_id_hash` | `course_id` |
| `risk_event_id_hash` | `risk_event_id` |
| `source_id_hash` | `source_id` |
| `gateway_event_id_hash` | `gateway_event_id` |
| `mail_message_id_hash` | `mail_message_id` |
| `mail_message_recipient_id_hash` | `mail_message_recipient_id` |
| `mail_quarantine_item_id_hash` | `mail_quarantine_item_id` |
| `quarantine_item_id_hash` | `quarantine_item_id` |
| `policy_rule_id_hash` | `policy_rule_id` |
| `export_id_hash` | `export_id` |
| `connector_id_hash` | `connector_id` |
| `sender_domain_hash` | `sender_domain` |
| `recipient_domain_hash` | `recipient_domain` |

## 7. How the envelope arrives at each SIEM

### 7.1 Splunk HTTP Event Collector (`splunk_hec`)

The body is a HEC event. Point the connector at `https://<your-hec-host>:8088/services/collector/event`
with the authorization value `Splunk <HEC token>`.

<!-- fields:splunk_hec -->
| Field | Type | Description |
| --- | --- | --- |
| `time` | integer | `event.occurred_at` as Unix epoch seconds. |
| `host` | string | Always `empowsec`. |
| `source` | string | Always `empowsec:governance`. |
| `sourcetype` | string | Always `_json`. |
| `event` | object | The envelope from section 3 (with `schema.profile` = `splunk_hec`). |

In Splunk the envelope fields keep their paths: `event.type`, `actor.id`,
`evidence.payload.user_id`, and arrays get `{}`: `evidence.payload.rule_hits{}`. The Splunk app in
`splunk/` sets JSON field extraction for `source=empowsec:governance`.

### 7.2 Microsoft Sentinel (`sentinel_log_analytics`)

The body is the envelope from section 3 (with `schema.profile` = `sentinel`) plus three top-level
fields:

<!-- fields:sentinel_body -->
| Field | Type | Description |
| --- | --- | --- |
| `TimeGenerated` | string (date-time) | Same as `event.occurred_at`. |
| `EventType` | string | Same as `event.type`. |
| `CompanyId` | integer | Same as `tenant.company_id`. |

Azure Monitor's Logs Ingestion API needs an Entra ID bearer token that expires, so the connector
posts to an HTTPS relay that adds the token. `sentinel/deploy/azuredeploy-ingestion.json` deploys
that relay (a Logic App with a managed identity), a data collection endpoint and rule, and the
custom table `EmpowSecGovernance_CL` with these columns:

<!-- fields:sentinel_table -->
| Column | Type | Source field |
| --- | --- | --- |
| `TimeGenerated` | datetime | `TimeGenerated` (`event.occurred_at`) |
| `OccurredAt` | datetime | `event.occurred_at` |
| `IngestedAt` | datetime | `event.ingested_at` |
| `EventId` | string | `event.id` |
| `EventType` | string | `event.type` |
| `Capability` | string | `event.capability` |
| `EventSource` | string | `event.source` |
| `Severity` | string | `event.severity` |
| `IdempotencyKey` | string | `event.idempotency_key` |
| `CompanyId` | long | `tenant.company_id` |
| `ActorType` | string | `actor.type` |
| `ActorId` | string | `actor.id` |
| `ActorEmailHash` | string | `actor.email_hash` |
| `ResourceType` | string | `resource.type` |
| `ResourceId` | string | `resource.id` |
| `ResourceKeyHash` | string | `resource.key_hash` |
| `ResourceAttributes` | dynamic | `resource.attributes` |
| `Payload` | dynamic | `evidence.payload` |
| `PayloadHash` | string | `evidence.payload_hash` |
| `SchemaName` | string | `schema.name` |
| `SchemaVersion` | string | `schema.version` |
| `SchemaProfile` | string | `schema.profile` |
| `RedactionProfile` | string | `privacy.redaction_profile` |
| `RawFieldFamilies` | dynamic | `privacy.raw_field_families` |
| `FullMessageExported` | boolean | `privacy.full_message_exported` |
| `AttachmentContentsExported` | boolean | `privacy.attachment_contents_exported` |

Payload keys are read as `Payload.<key>`, for example `tostring(Payload.verdict)`.

### 7.3 Elastic (`elastic_ecs`)

The body is an ECS-style document. Point the connector at
`https://<your-elasticsearch>/logs-empowsec.governance-default/_doc` with the authorization value
`ApiKey <base64 API key>`, after installing the index template in `elastic/`.

<!-- fields:elastic_ecs -->
| Field | Type | Description |
| --- | --- | --- |
| `@timestamp` | string (date-time) | `event.occurred_at`. |
| `event` | object | ECS event fields. |
| `event.id` | string | Same as the envelope's `event.id`. |
| `event.kind` | string | Always `event`. |
| `event.category` | array of strings | Always `["configuration"]`. |
| `event.type` | array of strings | Always `["info"]`. Not the EmpowSec event type: use `empowsec.event.type`. |
| `event.dataset` | string | Always `empowsec.governance`. |
| `event.severity` | string | `info`, `warning` or `critical` (a string, not the numeric ECS severity). |
| `organization` | object | ECS organization. |
| `organization.id` | string | `tenant.company_id` as a string. |
| `empowsec` | object | The full envelope from section 3 (with `schema.profile` = `elastic_ecs`), for example `empowsec.event.type`, `empowsec.evidence.payload.user_id`. |

### 7.4 Webhook (`webhook`)

The body is exactly the envelope from section 3 (with `schema.profile` = `empowsec_json`).

## 8. Values you will see

| Field | Values |
| --- | --- |
| `risk.event_created` `evidence.payload.event_type` | `clicked_phishing`, `opened_phishing`, `replied_phishing`, `reported_phishing_sim`, `reported_phishing_real`, `reported_spam`, `training_overdue`, `completed_training_ontime`, `completed_remediation`, `failed_quiz`, `passed_quiz_first` |
| `evidence.payload.category` (risk) | `negative`, `positive` |
| `evidence.payload.verdict` (mail) | `delivered`, `tagged`, `quarantined`, `rejected`, `blocked`, `deferred` |
| `evidence.payload.delivery_status` (mail) | `pending`, `delivered`, `bounced`, `deferred`, `rejected`, `quarantined` |
| `evidence.payload.quarantine_type` | `spam`, `virus`, `attachment`, `policy`, `bulk` |
| `evidence.payload.status` (reported e-mail) | `pending_review`, `reviewed`, `false_positive`, `confirmed_threat`, `confirmed_spam` |
| `evidence.payload.status` (training) | `assigned`, `in_progress`, `completed`, `overdue`, `escalated` |
| `evidence.payload.action` (`governance.siem_connector_changed`) | `created`, `updated`, `paused`, `resumed`, `tested`, `deleted`, `deliveries_retried` |
| `evidence.payload.connector_type` | `webhook`, `splunk_hec`, `sentinel_log_analytics`, `elastic_ecs` |
| `evidence.payload.old_privacy_profile`, `new_privacy_profile` | `hash_redact`, `strict_redact` |
| `evidence.payload.channel` (`governance.evidence_export_downloaded`) | `web`, `api` |
| `evidence.payload.export_type` | `auditor_bundle` |

New values can appear over time; write queries that tolerate them.

## 9. Practical notes for queries

- Deduplicate on `event.id`. For "how many people clicked", count distinct `attempt_id` (or
  `attempt_id_hash`), not events: an attempt can produce more than one `phishing.clicked` event.
- Events identify people by EmpowSec user id (`actor.id`, `evidence.payload.user_id`), not by name or
  e-mail address. Look the id up in EmpowSec (or through the Company API) when you need the person.
- E-mail hashes (`recipient_email_hash`, `reporter_email_hash`, `sender_email_hash`) can be matched
  against your directory by hashing its addresses the same way (section 6).
- `risk.event_created` events describe single risk events. They are not a person's risk score; use
  the EmpowSec reports for scores.
- Leave `governance.siem_test` out of counts and detections: it only proves that the connection works.
  The `X-EmpowSec-Governance-Test: true` header lets a webhook receiver drop it before storing.
- `governance.siem_connector_changed`, `governance.privacy_profile_changed` and
  `governance.evidence_export_downloaded` are your audit trail of the SIEM feed and of evidence
  leaving EmpowSec. `actor.email_hash` identifies the person, also under `strict_redact`. When an
  API key or OAuth client acted, `actor.type` is `api_key` or `oauth_client`, `actor.id` its id (null
  under `strict_redact`) and `evidence.payload.api_credential_name` the name your organization gave
  it.
