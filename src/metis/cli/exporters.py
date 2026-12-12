# SPDX-FileCopyrightText: Copyright 2025 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import csv
import html
import json
import re
from collections import Counter
from collections import defaultdict
from datetime import UTC
from datetime import datetime
from pathlib import Path
from typing import Tuple

from metis.json_io import atomic_text_writer
from metis.json_io import write_json_atomic
from metis.sarif.triage import METIS_TRIAGE_REASON_KEY
from metis.sarif.triage import METIS_TRIAGE_STATUS_KEY
from metis.sarif.triage import METIS_TRIAGE_TIMESTAMP_KEY
from metis.sarif.triage import extract_findings
from metis.sarif.writer import generate_sarif
from metis.severity import SEVERITY_PRIORITY

_CSV_COLUMNS = (
    ("File", "file"),
    ("Line", "line"),
    ("Severity", "severity"),
    ("CWE", "cwe"),
    ("Issue", "issue"),
    ("Reasoning", "reasoning"),
    ("Mitigation", "mitigation"),
    ("Confidence", "confidence"),
)


def export_html(
    report_data, output_path: Path, template: str, metis_version: str
) -> Path:
    """Render the HTML report template with the provided data."""
    issues = _flatten_issues(report_data)
    document = _build_html_document(issues, output_path.name, template, metis_version)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with atomic_text_writer(output_path) as handle:
        handle.write(document)
    return output_path


def export_sarif(
    report_data, output_path: Path, sarif_payload=None
) -> Tuple[Path, dict]:
    """Generate SARIF payload (or reuse) and persist it to disk."""
    payload = (
        sarif_payload if sarif_payload is not None else generate_sarif(report_data)
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(output_path, payload, indent=4)
    return output_path, payload


def export_csv(report_data, output_path: Path) -> Path:
    """Write flattened issues to a CSV file."""
    issues = _flatten_issues(report_data)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with atomic_text_writer(output_path, newline="") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow([header for header, _key in _CSV_COLUMNS])
        for issue in issues:
            writer.writerow([issue.get(key, "") for _header, key in _CSV_COLUMNS])
    return output_path


def _build_html_document(
    issues: list[dict], source_name: str, template: str, metis_version: str
) -> str:
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    display_name = Path(source_name).stem if source_name else source_name
    title = f"Metis Security Report - {display_name}"

    severity_counts: Counter[str] = Counter()
    cwe_counts: Counter[str] = Counter()
    by_file: defaultdict[str, Counter[str]] = defaultdict(Counter)
    by_folder: defaultdict[str, Counter[str]] = defaultdict(Counter)

    for issue in issues:
        severity = issue.get("severity") or "Unknown"
        if severity.capitalize() in SEVERITY_PRIORITY or severity.lower() == "unknown":
            severity = severity.capitalize()
        issue["severity"] = severity
        severity_counts[severity] += 1
        cwe_counts[issue["cwe"] or "CWE-Unknown"] += 1
        by_file[issue["file"]][severity] += 1
        by_folder[issue["folder"]][severity] += 1

    severity_order = [*reversed(SEVERITY_PRIORITY), "Unknown"]
    payload = {
        "issues": issues,
        "severityOrder": severity_order,
        "severityCounts": severity_counts,
        "cweCounts": cwe_counts,
        "fileStats": {
            name: {
                "count": counts.total(),
                "severityCounts": counts,
                "maxSeverity": next(
                    (level for level in severity_order if level in counts), "Unknown"
                ),
            }
            for name, counts in by_file.items()
        },
        "folderStats": {
            name: {"count": counts.total(), "severityCounts": counts}
            for name, counts in by_folder.items()
        },
    }
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    substitutions = {
        "__TITLE__": html.escape(title),
        "__GENERATED_AT__": html.escape(generated_at),
        "__DATA_JSON__": data_json,
        "__METIS_VERSION__": html.escape(metis_version),
    }
    return re.sub(
        "|".join(substitutions), lambda match: substitutions[match[0]], template
    )


def cwe_url(cwe: str) -> str:
    match = re.search(r"(\d+)", cwe)
    return (
        f"https://cwe.mitre.org/data/definitions/{match.group(1)}.html" if match else ""
    )


def _flatten_issues(report_data) -> list[dict]:
    issues: list[dict] = []
    if not isinstance(report_data, dict):
        return issues

    reviews = report_data.get("reviews", [])
    if "reviews" not in report_data:
        for finding in extract_findings(report_data, include_triaged=True):
            result = report_data["runs"][finding.run_index]["results"][
                finding.result_index
            ]
            properties = result.get("properties")
            reviews.append(
                {
                    "file": finding.file_path,
                    "reviews": [
                        {
                            **(properties if isinstance(properties, dict) else {}),
                            "issue": finding.message,
                            "line_number": finding.line,
                            "code_snippet": finding.snippet,
                        }
                    ],
                }
            )
    for file_entry in reviews:
        file_name = file_entry.get("file") or file_entry.get("file_path") or "Unknown"
        try:
            file_name = str(file_name)
        except Exception:  # pragma: no cover - defensive
            file_name = "Unknown"

        for issue in file_entry.get("reviews", []):
            severity = issue.get("severity") or "Unknown"
            if isinstance(severity, str):
                severity = severity.strip() or "Unknown"
            else:
                severity = str(severity)
            cwe = issue.get("cwe") or "CWE-Unknown"
            if isinstance(cwe, (list, tuple)):
                cwe = ", ".join(str(item) for item in cwe if item)
            else:
                cwe = str(cwe)

            issues.append(
                {
                    "file": file_name,
                    "line": str(issue.get("line_number") or ""),
                    "severity": severity,
                    "cwe": cwe,
                    "cweLink": cwe_url(cwe),
                    "issue": _coerce_to_string(issue.get("issue")),
                    "reasoning": _coerce_to_string(issue.get("reasoning")),
                    "mitigation": _coerce_to_string(issue.get("mitigation")),
                    "confidence": _coerce_to_string(issue.get("confidence")),
                    "snippet": _coerce_to_string(issue.get("code_snippet")),
                    "triageStatus": _coerce_to_string(
                        issue.get(METIS_TRIAGE_STATUS_KEY)
                    ),
                    "triageReason": _coerce_to_string(
                        issue.get(METIS_TRIAGE_REASON_KEY)
                    ),
                    "triageTimestamp": _coerce_to_string(
                        issue.get(METIS_TRIAGE_TIMESTAMP_KEY)
                    ),
                    "folder": file_name.partition("/")[0],
                }
            )

    return issues


def _coerce_to_string(value):
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:  # pragma: no cover - defensive
        return ""
