"""Build the Microsoft Sentinel ARM templates in sentinel/deploy/ (Python standard library only).

    sentinel/deploy/azuredeploy-ingestion.json
        Custom table EmpowSecGovernance_CL (columns from docs/event-schema.md, section 7.2), a data
        collection endpoint and rule, and a Logic App relay with a managed identity that forwards each
        event from the EmpowSec connector to the Logs Ingestion API.

    sentinel/deploy/azuredeploy-content.json
        The workbook, the EmpowSecEvents function, the hunting queries and the analytic rules, built
        from the files in sentinel/workbooks, sentinel/parsers, sentinel/hunting-queries and
        sentinel/analytic-rules.

Usage:
    python tools/build_sentinel.py            write the templates
    python tools/build_sentinel.py --check    exit 1 when the templates on disk are out of date
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from siemlib import REPO_ROOT, load_yaml, read_schema  # noqa: E402

SENTINEL = REPO_ROOT / "sentinel"
DEPLOY = SENTINEL / "deploy"
TABLE = "EmpowSecGovernance_CL"
INPUT_STREAM = "Custom-EmpowSecGovernanceRaw"
ARM_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
MONITORING_METRICS_PUBLISHER = "3913510d-42f4-4e42-8a64-420c390055eb"
CONVERT = {"string": "tostring", "datetime": "todatetime", "long": "tolong", "boolean": "tobool"}
INPUT_COLUMNS = [
    ("TimeGenerated", "datetime"),
    ("schema", "dynamic"),
    ("tenant", "dynamic"),
    ("event", "dynamic"),
    ("actor", "dynamic"),
    ("resource", "dynamic"),
    ("evidence", "dynamic"),
    ("privacy", "dynamic"),
]


def source_expression(source_cell: str, column_type: str) -> str:
    path = re.search(r"`([^`]+)`", source_cell).group(1)
    if path == "TimeGenerated":
        return "TimeGenerated"
    parts = path.split(".")
    expression = "".join(f"['{part}']" for part in parts)
    convert = CONVERT.get(column_type)
    return f"{convert}({expression})" if convert else expression


def table_columns() -> list[tuple[str, str, str]]:
    """(column, type, source cell) from the sentinel_table section of docs/event-schema.md."""
    text = (REPO_ROOT / "docs" / "event-schema.md").read_text(encoding="utf-8")
    block = text.split("<!-- fields:sentinel_table -->", 1)[1].strip().splitlines()
    rows = []
    for line in block[2:]:
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows.append((re.search(r"`([^`]+)`", cells[0]).group(1), cells[1], cells[2]))
    schema = read_schema()
    assert [r[0] for r in rows] == list(schema.sentinel_table), "sentinel_table rows could not be read"
    return rows


def transform_kql(columns: list[tuple[str, str, str]]) -> str:
    lines = [f"    {name} = {source_expression(source, kind)}" for name, kind, source in columns]
    return "source\n| project\n" + ",\n".join(lines)


def ingestion_template() -> dict:
    columns = table_columns()
    dce = "[resourceId('Microsoft.Insights/dataCollectionEndpoints', variables('dceName'))]"
    dcr = "[resourceId('Microsoft.Insights/dataCollectionRules', variables('dcrName'))]"
    logic_app = "[resourceId('Microsoft.Logic/workflows', variables('logicAppName'))]"
    table_id = f"[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspaceName'), '{TABLE}')]"
    workspace_id = "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]"
    ingestion_uri = (
        "[concat(reference(resourceId('Microsoft.Insights/dataCollectionEndpoints', variables('dceName')), '2022-06-01').logsIngestion.endpoint, "
        "'/dataCollectionRules/', reference(resourceId('Microsoft.Insights/dataCollectionRules', variables('dcrName')), '2022-06-01').immutableId, "
        f"'/streams/{INPUT_STREAM}?api-version=2023-01-01')]"
    )
    return {
        "$schema": ARM_SCHEMA,
        "contentVersion": "1.0.0.0",
        "metadata": {
            "description": "EmpowSec SIEM content: custom table, data collection rule and HTTPS relay that receives events "
                           "from the EmpowSec sentinel_log_analytics connector. Copyright (c) 2026 EmpowSec Corporation, MIT License.",
            "author": "EmpowSec Corporation",
        },
        "parameters": {
            "workspaceName": {
                "type": "string",
                "metadata": {"description": "Name of the Log Analytics workspace (with Microsoft Sentinel) in this resource group."},
            },
            "location": {
                "type": "string",
                "defaultValue": "[resourceGroup().location]",
                "metadata": {"description": "Region of the workspace."},
            },
            "namePrefix": {
                "type": "string",
                "defaultValue": "empowsec",
                "maxLength": 30,
                "metadata": {"description": "Prefix for the data collection endpoint, rule and Logic App names."},
            },
        },
        "variables": {
            "dceName": "[concat(parameters('namePrefix'), '-governance-dce')]",
            "dcrName": "[concat(parameters('namePrefix'), '-governance-dcr')]",
            "logicAppName": "[concat(parameters('namePrefix'), '-governance-relay')]",
        },
        "resources": [
            {
                "type": "Microsoft.OperationalInsights/workspaces/tables",
                "apiVersion": "2022-10-01",
                "name": f"[concat(parameters('workspaceName'), '/{TABLE}')]",
                "properties": {
                    "plan": "Analytics",
                    "schema": {
                        "name": TABLE,
                        "description": "EmpowSec governance events (phishing simulations, reported e-mails, training, risk, mail gateway).",
                        "columns": [{"name": name, "type": kind} for name, kind, _ in columns],
                    },
                },
            },
            {
                "type": "Microsoft.Insights/dataCollectionEndpoints",
                "apiVersion": "2022-06-01",
                "name": "[variables('dceName')]",
                "location": "[parameters('location')]",
                "properties": {"networkAcls": {"publicNetworkAccess": "Enabled"}},
            },
            {
                "type": "Microsoft.Insights/dataCollectionRules",
                "apiVersion": "2022-06-01",
                "name": "[variables('dcrName')]",
                "location": "[parameters('location')]",
                "dependsOn": [dce, table_id],
                "properties": {
                    "dataCollectionEndpointId": dce,
                    "streamDeclarations": {
                        INPUT_STREAM: {"columns": [{"name": name, "type": kind} for name, kind in INPUT_COLUMNS]},
                    },
                    "destinations": {
                        "logAnalytics": [{"workspaceResourceId": workspace_id, "name": "workspace"}],
                    },
                    "dataFlows": [
                        {
                            "streams": [INPUT_STREAM],
                            "destinations": ["workspace"],
                            "transformKql": transform_kql(columns),
                            "outputStream": f"Custom-{TABLE}",
                        }
                    ],
                },
            },
            {
                "type": "Microsoft.Logic/workflows",
                "apiVersion": "2019-05-01",
                "name": "[variables('logicAppName')]",
                "location": "[parameters('location')]",
                "dependsOn": [dce, dcr],
                "identity": {"type": "SystemAssigned"},
                "properties": {
                    "state": "Enabled",
                    "definition": {
                        "$schema": "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#",
                        "contentVersion": "1.0.0.0",
                        "parameters": {},
                        "triggers": {
                            "manual": {
                                "type": "Request",
                                "kind": "Http",
                                "inputs": {"method": "POST", "schema": {"type": "object"}},
                            }
                        },
                        "actions": {
                            "Send_to_Log_Analytics": {
                                "type": "Http",
                                "runAfter": {},
                                "inputs": {
                                    "method": "POST",
                                    "uri": ingestion_uri,
                                    "headers": {"Content-Type": "application/json"},
                                    "body": "@createArray(triggerBody())",
                                    "authentication": {"type": "ManagedServiceIdentity", "audience": "https://monitor.azure.com"},
                                    "retryPolicy": {"type": "none"},
                                },
                            },
                            "Accepted": {
                                "type": "Response",
                                "kind": "Http",
                                "runAfter": {"Send_to_Log_Analytics": ["Succeeded"]},
                                "inputs": {"statusCode": 202},
                            },
                            "Retry_later": {
                                "type": "Response",
                                "kind": "Http",
                                "runAfter": {"Send_to_Log_Analytics": ["Failed", "TimedOut"]},
                                "inputs": {"statusCode": 503},
                            },
                        },
                        "outputs": {},
                    },
                },
            },
            {
                "type": "Microsoft.Authorization/roleAssignments",
                "apiVersion": "2022-04-01",
                "scope": "[format('Microsoft.Insights/dataCollectionRules/{0}', variables('dcrName'))]",
                "name": "[guid(resourceId('Microsoft.Insights/dataCollectionRules', variables('dcrName')), variables('logicAppName'), 'monitoring-metrics-publisher')]",
                "dependsOn": [dcr, logic_app],
                "properties": {
                    "roleDefinitionId": f"[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '{MONITORING_METRICS_PUBLISHER}')]",
                    "principalId": "[reference(resourceId('Microsoft.Logic/workflows', variables('logicAppName')), '2019-05-01', 'full').identity.principalId]",
                    "principalType": "ServicePrincipal",
                },
            },
        ],
        "outputs": {
            "logicAppName": {"type": "string", "value": "[variables('logicAppName')]"},
            "dataCollectionRuleId": {"type": "string", "value": dcr},
        },
    }


def iso_duration(value: str) -> str:
    match = re.fullmatch(r"(\d+)([mhd])", str(value))
    if not match:
        raise ValueError(f"unsupported duration: {value}")
    number, unit = match.groups()
    return f"P{number}D" if unit == "d" else f"PT{number}{unit.upper()}"


TRIGGER_OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}


def load(folder: str) -> list[tuple[Path, dict]]:
    return [(path, load_yaml(path.read_text(encoding="utf-8"))) for path in sorted((SENTINEL / folder).glob("*.yaml"))]


def workspace_resource(child: str) -> str:
    return f"[concat(parameters('workspaceName'), '/{child}')]"


def content_template() -> dict:
    workbook = json.loads((SENTINEL / "workbooks" / "EmpowSecGovernance.json").read_text(encoding="utf-8"))
    resources: list[dict] = [
        {
            "type": "Microsoft.Insights/workbooks",
            "apiVersion": "2022-04-01",
            "name": "[guid(resourceGroup().id, parameters('workspaceName'), 'empowsec-governance-workbook')]",
            "location": "[parameters('location')]",
            "kind": "shared",
            "properties": {
                "displayName": "[parameters('workbookDisplayName')]",
                "serializedData": json.dumps(workbook, separators=(",", ":")),
                "version": "1.0",
                "sourceId": "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
                "category": "sentinel",
            },
        }
    ]
    for _, parser in load("parsers"):
        resources.append({
            "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
            "apiVersion": "2020-08-01",
            "name": workspace_resource(f"empowsec-function-{parser['FunctionName'].lower()}"),
            "properties": {
                "category": "EmpowSec",
                "displayName": parser["Function"]["Title"],
                "query": parser["FunctionQuery"],
                "functionAlias": parser["FunctionAlias"],
                "version": 2,
            },
        })
    for _, hunting in load("hunting-queries"):
        tags = [{"name": "description", "value": hunting["description"].strip()}]
        if hunting.get("tactics"):
            tags.append({"name": "tactics", "value": ",".join(hunting["tactics"])})
        if hunting.get("relevantTechniques"):
            tags.append({"name": "techniques", "value": ",".join(hunting["relevantTechniques"])})
        resources.append({
            "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
            "apiVersion": "2020-08-01",
            "name": workspace_resource(f"empowsec-hunting-{hunting['id']}"),
            "properties": {
                "category": "Hunting Queries",
                "displayName": hunting["name"],
                "query": hunting["query"],
                "version": 2,
                "tags": tags,
            },
        })
    for _, rule in load("analytic-rules"):
        properties = {
            "displayName": rule["name"],
            "description": rule["description"].strip(),
            "severity": rule["severity"],
            "enabled": "[parameters('enableAnalyticRules')]",
            "query": rule["query"],
            "queryFrequency": iso_duration(rule["queryFrequency"]),
            "queryPeriod": iso_duration(rule["queryPeriod"]),
            "triggerOperator": TRIGGER_OPERATORS[rule["triggerOperator"]],
            "triggerThreshold": rule["triggerThreshold"],
            "suppressionDuration": "PT5H",
            "suppressionEnabled": False,
            "tactics": rule.get("tactics") or [],
            "techniques": rule.get("relevantTechniques") or [],
        }
        if rule.get("customDetails"):
            properties["customDetails"] = rule["customDetails"]
        if rule.get("eventGroupingSettings"):
            properties["eventGroupingSettings"] = rule["eventGroupingSettings"]
        resources.append({
            "type": "Microsoft.SecurityInsights/alertRules",
            "apiVersion": "2023-02-01",
            "scope": "[format('Microsoft.OperationalInsights/workspaces/{0}', parameters('workspaceName'))]",
            "name": rule["id"],
            "kind": "Scheduled",
            "properties": properties,
        })
    return {
        "$schema": ARM_SCHEMA,
        "contentVersion": "1.0.0.0",
        "metadata": {
            "description": "EmpowSec SIEM content for Microsoft Sentinel: workbook, EmpowSecEvents function, hunting queries "
                           "and analytic rules. Deploy azuredeploy-ingestion.json first. "
                           "Copyright (c) 2026 EmpowSec Corporation, MIT License.",
            "author": "EmpowSec Corporation",
        },
        "parameters": {
            "workspaceName": {
                "type": "string",
                "metadata": {"description": "Name of the Log Analytics workspace (with Microsoft Sentinel) in this resource group."},
            },
            "location": {
                "type": "string",
                "defaultValue": "[resourceGroup().location]",
                "metadata": {"description": "Region for the workbook."},
            },
            "workbookDisplayName": {
                "type": "string",
                "defaultValue": "EmpowSec security awareness and e-mail security",
                "metadata": {"description": "Name of the workbook."},
            },
            "enableAnalyticRules": {
                "type": "bool",
                "defaultValue": True,
                "metadata": {"description": "Create the analytic rules enabled."},
            },
        },
        "resources": resources,
    }


def render() -> dict[Path, str]:
    return {
        DEPLOY / "azuredeploy-ingestion.json": json.dumps(ingestion_template(), indent=2) + "\n",
        DEPLOY / "azuredeploy-content.json": json.dumps(content_template(), indent=2) + "\n",
    }


def main(argv: list[str]) -> int:
    files = render()
    if "--check" in argv:
        stale = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
        for path in stale:
            print(f"out of date: {path.relative_to(REPO_ROOT)} (run python tools/build_sentinel.py)")
        return 1 if stale else 0
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
