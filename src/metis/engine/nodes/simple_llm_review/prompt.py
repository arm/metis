# SPDX-FileCopyrightText: Copyright 2025 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import logging

from metis.engine.helpers import apply_custom_guidance
from metis.engine.nodes.simple_llm_review.schema import ReviewIssueModel
from metis.sarif.triage import TRIAGE_ANNOTATION_KEYS
from metis.severity import SEVERITY_ALIASES
from metis.severity import SEVERITY_TITLES
from metis.severity import Severity

logger = logging.getLogger("metis")

_REQUIRED_REVIEW_STR_FIELDS = tuple(
    name
    for name, field in ReviewIssueModel.model_fields.items()
    if field.annotation in (str, Severity)
)


def normalize_review_fields(item: dict) -> dict:
    for key in TRIAGE_ANNOTATION_KEYS:
        item.pop(key, None)
    if not item.get("cwe"):
        item["cwe"] = "CWE-Unknown"
    sev = item.get("severity")
    if isinstance(sev, str) and sev.strip():
        normalized = sev.strip().upper()
        normalized = SEVERITY_ALIASES.get(normalized, normalized)
        item["severity"] = SEVERITY_TITLES.get(normalized, sev.strip())
    return item


def sanitize_review_payload(payload):
    """
    Normalize review entries so that required keys always exist.
    Missing string fields become empty strings and confidence defaults to 0.0.
    """
    reviews = payload.get("reviews")
    if not isinstance(reviews, list):
        return []

    sanitized: list[dict] = []
    for idx, review in enumerate(reviews):
        if not isinstance(review, dict):
            logger.debug(
                "Structured review entry %s is not a dict; normalizing to empty fields",
                idx,
            )
            empty_entry = {field: "" for field in _REQUIRED_REVIEW_STR_FIELDS}
            empty_entry["confidence"] = 0.0
            empty_entry["issue"] = str(review)
            sanitized.append(empty_entry)
            continue

        normalized = dict(review)
        for field in _REQUIRED_REVIEW_STR_FIELDS:
            value = normalized.get(field)
            if isinstance(value, str):
                normalized[field] = value.strip()
            elif value is None:
                normalized[field] = ""
            else:
                normalized[field] = str(value).strip()

        confidence_raw = normalized.get("confidence")
        confidence = 0.0
        if isinstance(confidence_raw, (int, float)):
            confidence = float(confidence_raw)
        elif isinstance(confidence_raw, str):
            try:
                confidence = float(confidence_raw.strip())
            except ValueError:
                pass
        normalized["confidence"] = confidence

        sanitized.append(normalize_review_fields(normalized))

    return sanitized


def security_review_report_prompt(plugin_config) -> str:
    return plugin_config.get("general_prompts", {}).get("security_review_report", "")


def review_system_prompt(
    plugin_config,
    language_prompts,
    default_prompt_key,
    custom_prompt_text,
    custom_guidance_precedence,
    schema_prompt_section,
):
    """Apply the same prompt selection for graph-based and simple review."""
    return build_review_system_prompt(
        language_prompts,
        default_prompt_key,
        security_review_report_prompt(plugin_config),
        custom_prompt_text,
        custom_guidance_precedence,
        schema_prompt_section,
    )


def build_review_system_prompt(
    language_prompts,
    default_prompt_key,
    report_prompt,
    custom_prompt_text,
    custom_guidance_precedence,
    schema_prompt_section,
):
    """Select one set of review instructions and attach the output contract once."""
    task = (language_prompts.get(default_prompt_key) or "").strip()
    checks = (language_prompts.get("security_review_checks") or "").strip()
    if task and checks:
        base = f"{task}\n{checks}"
    else:
        task = (
            "Review security failures introduced or affected by FILE_CHANGES."
            if default_prompt_key == "security_review"
            else "Review security failures in the assigned FILE."
        )
        base = f"{task}\n{report_prompt}"

    if not schema_prompt_section.strip():
        raise ValueError("Review schema fields are required")
    schema_placeholder = "[[REVIEW_SCHEMA_FIELDS]]"
    base += '\n\nReturn a JSON object with only a "reviews" key containing an array of findings.'
    if schema_placeholder not in base:
        base += "\nUse the following fields for each finding:\n[[REVIEW_SCHEMA_FIELDS]]"
    base = base.replace(schema_placeholder, schema_prompt_section)
    base += '\nIf no finding is supported, return: {"reviews": []}'

    base = apply_custom_guidance(
        base, custom_prompt_text, custom_guidance_precedence or ""
    )
    return base.strip()
