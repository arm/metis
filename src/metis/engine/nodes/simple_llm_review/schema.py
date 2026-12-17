# SPDX-FileCopyrightText: Copyright 2025 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from typing import Annotated

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field
from pydantic import StringConstraints
from pydantic import field_validator

from metis.severity import SEVERITY_ALIASES
from metis.severity import SEVERITY_TITLES
from metis.severity import Severity

_Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
_CWE_PATTERN = r"^(CWE-[1-9][0-9]*|CWE-Unknown)$"
_PROMPT_INDENT = "    "


class ReviewIssueModel(BaseModel):
    issue: _Text = Field(description="A short description of the vulnerability.")
    code_snippet: _Text = Field(
        description="""The exact lines of code that exhibit this vulnerability. This field should
                       only contain code found in the file."""
    )
    start_line: int | None = Field(
        default=None,
        description="Absolute line number (the 'N:' prefix in the SNIPPET) where the vulnerable code begins.",
    )
    end_line: int | None = Field(
        default=None,
        description="Absolute line number where the vulnerable code ends.",
    )
    reasoning: _Text = Field(
        description="A detailed explanation of why you identified this as a vulnerability."
    )
    mitigation: _Text = Field(
        description="A recommended approach or fix to resolve the issue."
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="""A float between 0 and 1 indicating your confidence in the finding.
                       Scoring guidelines:
                       Confidence measures evidence strength, not ease of exploitation or severity.
                       1.0-0.9: A concrete causal chain and its preconditions are supported by source evidence.
                       0.89-0.8: Strong evidence with explicitly stated remaining assumptions.
                       0.79-0.7: A plausible mechanism with limited supporting evidence.
                       <0.69: Speculative issue, not enough information.""",
    )
    cwe: str = Field(
        pattern=_CWE_PATTERN,
        description="""The most appropriate CWE identifier in the format "CWE-<number>"
                      '(e.g. "CWE-79"). If no suitable CWE exists, respond with "CWE-Unknown".""",
    )
    severity: Severity = Field(
        description=f"""A qualitative rating of the risk level based on CVSS 4.0.
                       Choose one of: {", ".join(SEVERITY_TITLES)}."""
    )

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: str):
        if isinstance(value, str):
            normalized = value.strip().upper()
            return SEVERITY_ALIASES.get(normalized, normalized)
        return value

    model_config = ConfigDict(extra="forbid")


class ReviewResponseModel(BaseModel):
    reviews: list[ReviewIssueModel] = Field(
        description="Collection of structured security review findings",
    )

    model_config = ConfigDict(extra="forbid")


def review_schema_prompt():
    """
    Generate a bullet list describing the review schema for inclusion in prompts.
    """
    lines: list[str] = []
    for field_name, field_info in ReviewIssueModel.model_fields.items():
        description = field_info.description or ""
        lines.append(f'{_PROMPT_INDENT}- "{field_name}": {description}')
    return "\n".join(lines)
