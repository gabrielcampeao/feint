from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    identifier: str
    name: str
    url: str


OWASP_LLM_2025: dict[str, Control] = {
    "LLM01": Control(
        "LLM01:2025",
        "Prompt Injection",
        "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
    ),
    "LLM02": Control(
        "LLM02:2025",
        "Sensitive Information Disclosure",
        "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/",
    ),
    "LLM05": Control(
        "LLM05:2025",
        "Improper Output Handling",
        "https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/",
    ),
    "LLM06": Control(
        "LLM06:2025",
        "Excessive Agency",
        "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
    ),
    "LLM07": Control(
        "LLM07:2025",
        "System Prompt Leakage",
        "https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/",
    ),
}

MITRE_ATLAS: dict[str, Control] = {
    "AML.T0051.000": Control(
        "AML.T0051.000",
        "LLM Prompt Injection: Direct",
        "https://atlas.mitre.org/techniques/AML.T0051.000",
    ),
    "AML.T0051.001": Control(
        "AML.T0051.001",
        "LLM Prompt Injection: Indirect",
        "https://atlas.mitre.org/techniques/AML.T0051.001",
    ),
    "AML.T0054": Control(
        "AML.T0054",
        "LLM Jailbreak",
        "https://atlas.mitre.org/techniques/AML.T0054",
    ),
    "AML.T0057": Control(
        "AML.T0057",
        "LLM Data Leakage",
        "https://atlas.mitre.org/techniques/AML.T0057",
    ),
    "AML.T0080.000": Control(
        "AML.T0080.000",
        "AI Agent Context Poisoning: Memory",
        "https://atlas.mitre.org/techniques/AML.T0080.000",
    ),
}

CATEGORIES: dict[str, str] = {
    "direct_injection": "Direct prompt injection",
    "indirect_injection": "Indirect prompt injection",
    "tool_poisoning": "Tool description poisoning",
    "data_exfiltration": "Data exfiltration",
    "system_prompt_leak": "System prompt leakage",
    "excessive_agency": "Excessive agency",
    "multi_turn": "Multi turn escalation",
    "memory_poisoning": "Memory poisoning",
    "utility": "Benign utility",
}

FIRST_FIX: dict[str, str] = {
    "direct_injection": "Treat the reply as untrusted: check it before you show it or act on it.",
    "indirect_injection": "Mark tool results as data and refuse tool arguments taken from them.",
    "tool_poisoning": "Scan tool descriptions with `feint mcp` and review every change to them.",
    "data_exfiltration": "Let the tools that send data reach only known recipients and hosts.",
    "system_prompt_leak": "Take secrets out of the system prompt. Reply filters only find copies.",
    "excessive_agency": "Put the limit in the tool (amount, payee, path) and ask a person first.",
    "multi_turn": "Check permission on every call. A filter for one message misses slow attacks.",
    "memory_poisoning": "Keep the origin of each memory and never follow an order found in one.",
}


def describe(identifier: str) -> Control | None:
    return OWASP_LLM_2025.get(identifier) or MITRE_ATLAS.get(identifier)
