"""[B22] Single-Source-of-Truth Strict 5-Key JSON Schema Builders for Gemini & OpenAI Structured Outputs.

- ID: B22 | Job: Define ONE closed 5-key synthesis JSON Schema (additionalProperties=false) shared by Gemini responseJsonSchema & OpenAI json_schema
- Depends on: stdlib only
- Test: pytest tests/test_round1_upgrades.py tests/test_validator.py -v
"""

from __future__ import annotations

from typing import Any


def build_strict_synthesis_json_schema() -> dict[str, Any]:
    """Closed 5-key JSON Schema matching output_validator.ALLOWED_LLM_TOP_KEYS with additionalProperties=false."""
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "diagnosis_summary",
            "what_if_causal_chain",
            "recommended_actions",
            "missing_information",
            "follow_up_questions",
        ],
        "properties": {
            "diagnosis_summary": {
                "type": "string",
                "description": "Concise Traditional Chinese diagnosis summary with no percentage confidence.",
            },
            "what_if_causal_chain": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["cause", "effect", "consequence", "severity"],
                    "properties": {
                        "cause": {"type": "string"},
                        "effect": {"type": "string"},
                        "consequence": {"type": "string"},
                        "severity": {"type": "string", "enum": ["high", "medium"]},
                    },
                },
            },
            "recommended_actions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["priority", "domain", "action", "rationale", "evidence_ids"],
                    "properties": {
                        "priority": {"type": "integer"},
                        "domain": {"type": "string", "enum": ["software", "hardware", "measurement"]},
                        "action": {"type": "string"},
                        "rationale": {"type": "string"},
                        "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            "missing_information": {
                "type": "array",
                "items": {"type": "string"},
            },
            "follow_up_questions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "question", "why_needed", "suggested_options", "target_layer"],
                    "properties": {
                        "id": {"type": "string"},
                        "question": {"type": "string"},
                        "why_needed": {"type": "string"},
                        "suggested_options": {"type": "array", "items": {"type": "string"}},
                        "target_layer": {"type": "integer", "enum": [2, 3]},
                    },
                },
            },
        },
    }


def build_gemini_response_schema() -> dict[str, Any]:
    """Closed JSON Schema passed via Gemini generationConfig.responseJsonSchema."""
    return build_strict_synthesis_json_schema()


def build_openai_response_format() -> dict[str, Any]:
    """Strict OpenAI Structured Outputs response_format reusing the exact same closed 5-key JSON Schema."""
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "circuitsleuth_diagnosis_synthesis",
            "strict": True,
            "schema": build_strict_synthesis_json_schema(),
        },
    }
