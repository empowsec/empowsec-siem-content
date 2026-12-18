"""Validate the content of this repository (Python 3.9+, standard library only).

Checks:
  - every JSON, NDJSON, YAML, XML and Splunk .conf file parses;
  - the samples and the Sentinel ARM templates are up to date with their generators;
  - every sample event only has fields documented in docs/event-schema.md;
  - every query, rule, dashboard, workbook, field extraction, index template and ingest pipeline only
    references fields and event types documented in docs/event-schema.md;
  - Sentinel rule files have the fields Sentinel needs, and every detection exists for Sentinel,
    Splunk and Elastic.

Usage:
    python tools/validate.py
Exit code 0 when everything passes, 1 otherwise.
"""

from __future__ import annotations

import json
import re
import sys
# Only this repository's own XML files are parsed (no untrusted input), so the standard library parser is fine.
import xml.etree.ElementTree as ElementTree
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_sentinel  # noqa: E402
import generate_samples  # noqa: E402
from siemlib import REPO_ROOT, Schema, load_yaml, read_schema  # noqa: E402

EVENT_TYPE_LITERAL = re.compile(r"^(phishing|training|mail|reported_email|risk|governance)\.[a-z_]+$")
GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SENTINEL_SEVERITIES = {"Informational", "Low", "Medium", "High"}
SENTINEL_TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
    "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "Exfiltration",
    "CommandAndControl", "Impact", "PreAttack", "ImpairProcessControl", "InhibitResponseFunction",
}
KQL_STRING = re.compile(r"@?\"(?:[^\"\\\n]|\\.)*\"|@?'(?:[^'\\\n]|\\.)*'")
KQL_SOURCES = {"EmpowSecGovernance_CL", "EmpowSecEvents"}
SPL_FIELD = re.compile(r"(?<![\w.$])'?((?:schema|tenant|event|actor|resource|evidence|privacy)(?:\.[A-Za-z0-9_{}]+)+)")


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.checked: dict[str, int] = {}

    def error(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def count(self, what: str, number: int = 1) -> None:
        self.checked[what] = self.checked.get(what, 0) + number


def rel(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def repo_files(pattern: str) -> list[Path]:
    return sorted(p for p in REPO_ROOT.rglob(pattern) if ".git" not in p.parts)


# --------------------------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------------------------

def parse_conf(path: Path) -> dict[str, dict[str, str]]:
    stanzas: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    key, value = None, ""
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if key is not None:
            value += "\n" + line.rstrip("\\").rstrip() if line.endswith("\\") else "\n" + line
            if not line.endswith("\\"):
                current[key] = value
                key = None
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            name = stripped[1:-1]
            if name in stanzas:
                raise ValueError(f"line {number}: duplicate stanza [{name}]")
            current = stanzas.setdefault(name, {})
            continue
        if "=" not in stripped or current is None:
            raise ValueError(f"line {number}: expected 'key = value' inside a [stanza]")
        name, _, rest = stripped.partition("=")
        name, rest = name.strip(), rest.strip()
        if name in current:
            raise ValueError(f"line {number}: duplicate key {name}")
        if line.endswith("\\"):
            key, value = name, rest.rstrip("\\").rstrip()
        else:
            current[name] = rest
    if key is not None:
        raise ValueError("file ends inside a continued line")
    return stanzas


def check_parsing(report: Report) -> dict[str, object]:
    parsed: dict[str, object] = {}
    for path in repo_files("*.json"):
        try:
            parsed[rel(path)] = json.loads(path.read_text(encoding="utf-8"))
            report.count("JSON files")
        except ValueError as exc:
            report.error(rel(path), f"invalid JSON: {exc}")
    for path in repo_files("*.ndjson"):
        items = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip():
                try:
                    items.append(json.loads(line))
                except ValueError as exc:
                    report.error(rel(path), f"line {number}: invalid JSON: {exc}")
        parsed[rel(path)] = items
        report.count("NDJSON files")
    for pattern in ("*.yaml", "*.yml"):
        for path in repo_files(pattern):
            try:
                parsed[rel(path)] = load_yaml(path.read_text(encoding="utf-8"))
                report.count("YAML files")
            except ValueError as exc:
                report.error(rel(path), f"invalid YAML: {exc}")
    for path in repo_files("*.xml"):
        try:
            parsed[rel(path)] = ElementTree.parse(path)
            report.count("XML files")
        except ElementTree.ParseError as exc:
            report.error(rel(path), f"invalid XML: {exc}")
    for path in repo_files("*.conf"):
        try:
            parsed[rel(path)] = parse_conf(path)
            report.count("Splunk .conf files")
        except ValueError as exc:
            report.error(rel(path), f"invalid .conf: {exc}")
    for path in repo_files("*.meta"):
        try:
            parse_conf(path)
            report.count("Splunk .meta files")
        except ValueError as exc:
            report.error(rel(path), f"invalid .meta: {exc}")
    return parsed


# --------------------------------------------------------------------------------------------
# Schema and samples
# --------------------------------------------------------------------------------------------

def check_schema(schema: Schema, report: Report) -> None:
    where = "docs/event-schema.md"
    if len(schema.event_types) != len(set(schema.event_types)):
        report.error(where, "duplicate event types")
    for kind, table in (("payload", schema.payload), ("attributes", schema.attributes)):
        for event_type in table:
            if event_type not in schema.event_types:
                report.error(where, f"{kind} table for undocumented event type {event_type}")
    for event_type in schema.event_types:
        if event_type not in schema.payload:
            report.error(where, f"no payload table for {event_type}")
    for renamed, original in schema.strict_renames.items():
        if renamed != original + "_hash":
            report.error(where, f"strict rename {renamed} does not match {original}")
        if original not in schema.payload_keys() | schema.attribute_keys():
            report.error(where, f"strict rename of undocumented key {original}")
    for column in schema.sentinel_table:
        if not re.fullmatch(r"[A-Z][A-Za-z]*", column):
            report.error(where, f"Sentinel column {column} should be PascalCase")
    report.count("event types documented", len(schema.event_types))


def walk_paths(value, prefix: str = "") -> list[str]:
    paths = []
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else key
            paths.append(path)
            paths.extend(walk_paths(item, path))
    return paths


EXAMPLE_DOMAIN = re.compile(r"(^|\.)example\.(com|net|org)$")


def check_sample_values(where: str, value, report: Report, key: str = "") -> None:
    """Samples must be synthetic: e-mail addresses, domains and URLs only at example.com/.net/.org."""
    if isinstance(value, dict):
        for item_key, item in value.items():
            check_sample_values(where, item, report, item_key)
    elif isinstance(value, list):
        for item in value:
            check_sample_values(where, item, report, key)
    elif isinstance(value, str):
        hosts = re.findall(r"[\w.+-]+@([\w.-]+)", value) + re.findall(r"://([\w.-]+)", value)
        if "domain" in key and not key.endswith("_hash"):
            hosts.append(value)
        for host in hosts:
            if not EXAMPLE_DOMAIN.search(host.lower()):
                report.error(where, f"sample contains a non-example domain: {host}")


def check_envelope(where: str, body: dict, schema: Schema, report: Report, redaction: str) -> None:
    event_type = body.get("event", {}).get("type")
    if event_type not in schema.event_types:
        report.error(where, f"undocumented event type {event_type}")
        return
    allowed_payload = set(schema.payload.get(event_type, set()))
    allowed_attributes = set(schema.attributes.get(event_type, set()))
    if redaction == "strict_redact":
        allowed_payload |= {k for k, v in schema.strict_renames.items() if v in allowed_payload}
        allowed_attributes |= {k for k, v in schema.strict_renames.items() if v in allowed_attributes}
    for path in walk_paths(body):
        if path.startswith("evidence.payload."):
            key = path.split(".")[2]
            if key not in allowed_payload:
                report.error(where, f"payload key {key} is not documented for {event_type}")
        elif path.startswith("resource.attributes."):
            key = path.split(".")[2]
            if key not in allowed_attributes:
                report.error(where, f"resource attribute {key} is not documented for {event_type}")
        elif path not in schema.canonical:
            report.error(where, f"field {path} is not documented")
    for path in schema.canonical:
        node = body
        for part in path.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        if node is None and path.count(".") == 0:
            report.error(where, f"missing envelope object {path}")
    if body.get("privacy", {}).get("redaction_profile") != redaction:
        report.error(where, f"redaction_profile should be {redaction}")


def check_samples(schema: Schema, report: Report) -> None:
    for path, text in generate_samples.render().items():
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            report.error(rel(path), "out of date (run python tools/generate_samples.py)")
    on_disk = repo_files("samples/**/*.json")
    expected = set(generate_samples.render())
    for path in on_disk:
        if path not in expected:
            report.error(rel(path), "not produced by tools/generate_samples.py")
    for path in on_disk:
        where = rel(path)
        body = json.loads(path.read_text(encoding="utf-8"))
        folder = path.parent.name
        check_sample_values(where, body, report)
        if folder in ("webhook", "webhook-strict_redact"):
            check_envelope(where, body, schema, report, "strict_redact" if folder.endswith("strict_redact") else "hash_redact")
        elif folder == "splunk_hec":
            if set(body) != schema.splunk_hec:
                report.error(where, f"top-level keys {sorted(body)} differ from the splunk_hec table")
            check_envelope(where, body.get("event", {}), schema, report, "hash_redact")
        elif folder == "sentinel":
            envelope = {k: v for k, v in body.items() if k not in schema.sentinel_body}
            if not schema.sentinel_body <= set(body):
                report.error(where, "missing TimeGenerated, EventType or CompanyId")
            check_envelope(where, envelope, schema, report, "hash_redact")
        elif folder == "elastic_ecs":
            for field in walk_paths({k: v for k, v in body.items() if k != "empowsec"}):
                if field not in schema.elastic_ecs:
                    report.error(where, f"field {field} is not in the elastic_ecs table")
            check_envelope(where, body.get("empowsec", {}), schema, report, "hash_redact")
        else:
            report.error(where, f"unknown sample folder {folder}")
        report.count("sample events")


# --------------------------------------------------------------------------------------------
# Query checks
# --------------------------------------------------------------------------------------------

def check_event_type_literals(where: str, literals: list[str], schema: Schema, report: Report) -> None:
    for literal in literals:
        if EVENT_TYPE_LITERAL.match(literal) and literal not in schema.event_types:
            report.error(where, f"unknown event type {literal!r}")


def kql_aliases(query: str) -> set[str]:
    stripped = KQL_STRING.sub('""', query)
    aliases = set(re.findall(r"\b([A-Za-z_]\w*)\s*=(?![=~])", stripped))
    aliases |= set(re.findall(r"\blet\s+([A-Za-z_]\w*)", stripped))
    return aliases


def check_kql(where: str, query: str, schema: Schema, report: Report, extra_columns: set[str]) -> set[str]:
    """Check one KQL query and return the columns it defines."""
    externals: set[str] = set()
    for directive in re.findall(r"//\s*external-columns:(.*)", query):
        externals |= {name.strip() for name in directive.split(",") if name.strip()}
    literals = [match.group(0).lstrip("@")[1:-1] for match in KQL_STRING.finditer(query)]
    check_event_type_literals(where, literals, schema, report)
    for container, key_a, key_b in re.findall(
            r"\b(Payload|ResourceAttributes)\s*(?:\.\s*([A-Za-z_]\w*)|\[\s*[\"']([^\"']+)[\"']\s*\])", query):
        key = key_a or key_b
        allowed = schema.payload_keys() if container == "Payload" else schema.attribute_keys()
        if key not in allowed:
            report.error(where, f"{container}.{key} is not a documented key")
    code = KQL_STRING.sub('""', query)
    code = re.sub(r"//[^\n]*", "", code)
    code = re.sub(r"\{[A-Za-z]+(?::[A-Za-z]+)?\}", "", code)
    aliases = kql_aliases(query)
    if not any(source in code for source in KQL_SOURCES):
        report.error(where, "query does not read EmpowSecGovernance_CL or EmpowSecEvents")
    allowed = set(schema.sentinel_table) | KQL_SOURCES | aliases | externals | extra_columns
    for name in re.findall(r"(?<![\w.])([A-Z][A-Za-z0-9_]*)\b", code):
        if name not in allowed:
            report.error(where, f"unknown column or name {name}")
    report.count("KQL queries")
    return aliases


def check_sentinel(schema: Schema, parsed: dict, report: Report) -> list[str]:
    for path, text in build_sentinel.render().items():
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            report.error(rel(path), "out of date (run python tools/build_sentinel.py)")
    ingestion = parsed.get("sentinel/deploy/azuredeploy-ingestion.json", {})
    for resource in ingestion.get("resources", []):
        if resource.get("type") == "Microsoft.OperationalInsights/workspaces/tables":
            columns = {c["name"]: c["type"] for c in resource["properties"]["schema"]["columns"]}
            if columns != schema.sentinel_table:
                report.error("sentinel/deploy/azuredeploy-ingestion.json", "table columns differ from docs/event-schema.md")

    parser_columns: set[str] = set()
    for name, data in parsed.items():
        if name.startswith("sentinel/parsers/"):
            for key in ("id", "Function", "FunctionName", "FunctionAlias", "FunctionQuery"):
                if key not in data:
                    report.error(name, f"missing {key}")
            parser_columns |= check_kql(name, data.get("FunctionQuery", ""), schema, report, set())

    ids: set[str] = set()
    names: list[str] = []
    for name, data in sorted(parsed.items()):
        if name.startswith("sentinel/analytic-rules/"):
            required = ("id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency", "queryPeriod",
                        "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques", "query", "version", "kind")
        elif name.startswith("sentinel/hunting-queries/"):
            required = ("id", "name", "description", "requiredDataConnectors", "tactics", "relevantTechniques", "query", "version")
        else:
            continue
        for key in required:
            if key not in data:
                report.error(name, f"missing {key}")
        if not GUID.match(str(data.get("id", ""))):
            report.error(name, "id must be a lower-case GUID")
        if data.get("id") in ids:
            report.error(name, "duplicate id")
        ids.add(data.get("id"))
        for tactic in data.get("tactics") or []:
            if tactic not in SENTINEL_TACTICS:
                report.error(name, f"unknown tactic {tactic}")
        for technique in data.get("relevantTechniques") or []:
            if not re.fullmatch(r"T\d{4}", technique):
                report.error(name, f"technique {technique} should look like T1566")
        columns = check_kql(name, data.get("query", ""), schema, report, parser_columns)
        if name.startswith("sentinel/analytic-rules/"):
            names.append(data.get("name"))
            if data.get("severity") not in SENTINEL_SEVERITIES:
                report.error(name, f"severity must be one of {sorted(SENTINEL_SEVERITIES)}")
            try:
                frequency = build_sentinel.iso_duration(data["queryFrequency"])
                period = build_sentinel.iso_duration(data["queryPeriod"])
                if to_minutes(period) > 14 * 24 * 60:
                    report.error(name, "queryPeriod can be at most 14 days")
                if to_minutes(frequency) > to_minutes(period):
                    report.error(name, "queryFrequency must not be longer than queryPeriod")
            except (KeyError, ValueError) as exc:
                report.error(name, f"bad duration: {exc}")
            if data.get("triggerOperator") not in build_sentinel.TRIGGER_OPERATORS:
                report.error(name, "triggerOperator must be gt, lt, eq or ne")
            for detail, column in (data.get("customDetails") or {}).items():
                if not re.fullmatch(r"[A-Za-z0-9]{1,20}", detail):
                    report.error(name, f"custom detail key {detail} must be 1-20 letters or digits")
                if column not in columns | set(schema.sentinel_table):
                    report.error(name, f"custom detail column {column} is not produced by the query")

    workbook = parsed.get("sentinel/workbooks/EmpowSecGovernance.json", {})
    for index, item_query in enumerate(workbook_queries(workbook)):
        check_kql(f"sentinel/workbooks/EmpowSecGovernance.json query {index + 1}", item_query, schema, report, parser_columns)
    return names


def to_minutes(duration: str) -> int:
    match = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", duration)
    days, hours, minutes = (int(x) if x else 0 for x in match.groups())
    return days * 1440 + hours * 60 + minutes


def workbook_queries(node) -> list[str]:
    found = []
    if isinstance(node, dict):
        if node.get("version") == "KqlItem/1.0" and "query" in node:
            found.append(node["query"])
        for value in node.values():
            found.extend(workbook_queries(value))
    elif isinstance(node, list):
        for value in node:
            found.extend(workbook_queries(value))
    return found


def check_spl(where: str, search: str, schema: Schema, report: Report, derived: set[str]) -> None:
    literals = re.findall(r"\"([^\"]*)\"", search)
    check_event_type_literals(where, literals, schema, report)
    for path in SPL_FIELD.findall(search):
        if not schema.canonical_path_exists(path):
            report.error(where, f"field {path} is not documented")
    for name in re.findall(r"\bempowsec_[a-z_]+\b", search):
        if name not in derived:
            report.error(where, f"unknown field or macro {name}")
    report.count("SPL searches")


def check_splunk(schema: Schema, parsed: dict, report: Report) -> list[str]:
    base = "splunk/empowsec_governance"
    props = parsed.get(f"{base}/default/props.conf", {})
    macros = parsed.get(f"{base}/default/macros.conf", {})
    derived = set(macros)
    stanza = props.get("source::empowsec:governance")
    if stanza is None:
        report.error(f"{base}/default/props.conf", "missing [source::empowsec:governance]")
        stanza = {}
    if stanza.get("KV_MODE") != "json":
        report.error(f"{base}/default/props.conf", "KV_MODE must be json")
    for key, value in stanza.items():
        if key.startswith("EVAL-"):
            derived.add(key[5:])
            check_spl(f"{base}/default/props.conf {key}", value, schema, report, derived)
    source = '"empowsec:governance"'
    if source not in macros.get("empowsec_events", {}).get("definition", ""):
        report.error(f"{base}/default/macros.conf", "empowsec_events must filter on source=\"empowsec:governance\"")
    names = []
    for name, settings in parsed.get(f"{base}/default/savedsearches.conf", {}).items():
        check_spl(f"{base}/default/savedsearches.conf [{name}]", settings.get("search", ""), schema, report, derived)
        if "`empowsec_events`" not in settings.get("search", ""):
            report.error(f"{base}/default/savedsearches.conf [{name}]", "search must start from `empowsec_events`")
        if settings.get("enableSched") == "1":
            names.append(name)
    for path, tree in parsed.items():
        if path.startswith(f"{base}/default/data/ui/views/"):
            for index, query in enumerate(tree.getroot().iter("query")):
                check_spl(f"{path} query {index + 1}", query.text or "", schema, report, derived)
    return names


def check_elastic_field(where: str, field: str, schema: Schema, report: Report, keys: set[str]) -> None:
    if field.startswith("empowsec."):
        if not schema.canonical_path_exists(field[len("empowsec."):]) and field != "empowsec":
            report.error(where, f"field {field} is not documented")
    elif field.startswith("empowsec_keys"):
        if field != "empowsec_keys" and field[len("empowsec_keys."):] not in keys:
            report.error(where, f"field {field} is not set by the ingest pipeline")
    elif field not in schema.elastic_ecs:
        report.error(where, f"field {field} is not in the elastic_ecs table")


def mapping_paths(properties: dict, prefix: str = "") -> list[str]:
    paths = []
    for name, spec in properties.items():
        path = f"{prefix}.{name}" if prefix else name
        paths.append(path)
        paths.extend(mapping_paths(spec.get("properties", {}), path))
    return paths


def check_elastic(schema: Schema, parsed: dict, report: Report) -> list[str]:
    pipeline = parsed.get("elastic/ingest-pipeline.json", {})
    keys = set()
    for processor in pipeline.get("processors", []):
        settings = processor.get("set", {})
        target = settings.get("field", "")
        if not target.startswith("empowsec_keys."):
            report.error("elastic/ingest-pipeline.json", f"unexpected target field {target}")
        keys.add(target[len("empowsec_keys."):])
        check_elastic_field("elastic/ingest-pipeline.json", settings.get("copy_from", ""), schema, report, keys)
    template = parsed.get("elastic/index-template.json", {})
    for path in mapping_paths(template.get("template", {}).get("mappings", {}).get("properties", {})):
        check_elastic_field("elastic/index-template.json", path, schema, report, keys)
    if template.get("template", {}).get("settings", {}).get("index.default_pipeline") != "empowsec-governance":
        report.error("elastic/index-template.json", "index.default_pipeline must be empowsec-governance")
    names = []
    seen = set()
    for rule in parsed.get("elastic/detection-rules.ndjson", []):
        where = f"elastic/detection-rules.ndjson [{rule.get('name')}]"
        for key in ("rule_id", "name", "description", "type", "query", "language", "index", "severity", "risk_score", "interval", "from"):
            if key not in rule:
                report.error(where, f"missing {key}")
        if rule.get("rule_id") in seen or not GUID.match(str(rule.get("rule_id", ""))):
            report.error(where, "rule_id must be a unique lower-case GUID")
        seen.add(rule.get("rule_id"))
        query = rule.get("query", "")
        check_event_type_literals(where, re.findall(r"\"([^\"]*)\"", query), schema, report)
        for field in re.findall(r"(?<![\w.])((?:empowsec|empowsec_keys|event|organization)(?:\.[A-Za-z0-9_]+)+)\s*:", query):
            check_elastic_field(where, field, schema, report, keys)
        threshold = rule.get("threshold") or {}
        for field in threshold.get("field", []):
            check_elastic_field(where, field, schema, report, keys)
        for item in threshold.get("cardinality", []):
            check_elastic_field(where, item.get("field", ""), schema, report, keys)
        names.append(rule.get("name"))
        report.count("Elastic rules")
    return names


def main() -> int:
    report = Report()
    schema = read_schema()
    check_schema(schema, report)
    parsed = check_parsing(report)
    check_samples(schema, report)
    sentinel_rules = check_sentinel(schema, parsed, report)
    splunk_rules = check_splunk(schema, parsed, report)
    elastic_rules = check_elastic(schema, parsed, report)
    if not (set(sentinel_rules) == set(splunk_rules) == set(elastic_rules)):
        report.error("detections", "Sentinel analytic rules, scheduled Splunk searches and Elastic rules should be the same set: "
                     f"Sentinel {sorted(sentinel_rules)}, Splunk {sorted(splunk_rules)}, Elastic {sorted(elastic_rules)}")
    report.count("detections (per SIEM)", len(sentinel_rules))
    for what, number in report.checked.items():
        print(f"  {what}: {number}")
    if report.errors:
        print(f"\n{len(report.errors)} problem(s):")
        for error in report.errors:
            print(f"  - {error}")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
