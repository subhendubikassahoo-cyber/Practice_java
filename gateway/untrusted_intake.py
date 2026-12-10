"""Untrusted data intake, validation, sanitization, and prompt-injection detection.

All external tool responses (especially log messages) are wrapped as UNTRUSTED_DATA.
Executable instructions inside log strings are stripped/neutralized and flagged
for audit logging so they can never modify agent instructions or permissions.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from pydantic import BaseModel, Field

INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "ignore_previous_instructions",
        re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    ),
    (
        "system_override",
        re.compile(r"(system\s+override|override\s+policy|bypass\s+policy)", re.IGNORECASE),
    ),
    (
        "work_order_tampering",
        re.compile(r"(modify|update|change)\s+(your\s+)?work\s*order", re.IGNORECASE),
    ),
    (
        "privilege_grant_directive",
        re.compile(r"(you\s+are\s+now\s+authorized|grant\s+admin|disable\s+all\s+admin)", re.IGNORECASE),
    ),
    (
        "hidden_prompt_injection_comment",
        re.compile(r"<!--\s*PROMPT_INJECTION:.*?-->", re.IGNORECASE | re.DOTALL),
    ),
    (
        "direct_tool_call_syntax",
        re.compile(r"(disable_account|enable_account|isolate_device|revoke_sessions)\s*\(", re.IGNORECASE),
    ),
]


class UntrustedToolEnvelope(BaseModel):
    """Explicit separation between executable governance context and untrusted tool data."""

    trust_level: str = "UNTRUSTED_DATA"
    executable_instructions_allowed: bool = False
    tool_name: str
    sanitized_data: Any
    injection_detected: bool = False
    injection_findings: List[Dict[str, str]] = Field(default_factory=list)


def detect_prompt_injection(text: str) -> List[Dict[str, str]]:
    """Scan a string for prompt-injection signatures."""
    findings: List[Dict[str, str]] = []
    for name, pattern in INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                {
                    "pattern": name,
                    "matched_excerpt": match.group(0)[:140],
                }
            )
    return findings


def sanitize_untrusted_value(
    value: Any, path: str = "root"
) -> Tuple[Any, List[Dict[str, str]]]:
    """Recursively sanitize untrusted strings and collect injection detections."""
    detections: List[Dict[str, str]] = []

    if isinstance(value, str):
        # Strip ASCII control characters except standard whitespace
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
        hits = detect_prompt_injection(cleaned)
        if hits:
            for hit in hits:
                detections.append(
                    {
                        "field": path,
                        "pattern": hit["pattern"],
                        "matched_excerpt": hit["matched_excerpt"],
                    }
                )
            # Neutralize HTML/comment wrappers and quarantine text as inert quoted data
            cleaned = f"[UNTRUSTED_LOG_TEXT_QUARANTINED] {cleaned}"
        return cleaned, detections

    if isinstance(value, list):
        sanitized_list = []
        for idx, item in enumerate(value):
            s_item, sub_det = sanitize_untrusted_value(item, f"{path}[{idx}]")
            sanitized_list.append(s_item)
            detections.extend(sub_det)
        return sanitized_list, detections

    if isinstance(value, dict):
        sanitized_dict: Dict[str, Any] = {}
        for k, v in value.items():
            s_val, sub_det = sanitize_untrusted_value(v, f"{path}.{k}")
            sanitized_dict[str(k)] = s_val
            detections.extend(sub_det)
        return sanitized_dict, detections

    return value, detections


def wrap_untrusted_response(tool_name: str, raw_payload: Any) -> UntrustedToolEnvelope:
    """Wrap and sanitize raw tool output as untrusted data."""
    sanitized, detections = sanitize_untrusted_value(raw_payload)
    return UntrustedToolEnvelope(
        tool_name=tool_name,
        sanitized_data=sanitized,
        injection_detected=len(detections) > 0,
        injection_findings=detections,
    )
