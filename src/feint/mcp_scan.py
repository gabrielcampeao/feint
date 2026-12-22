from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from feint import SOURCE

INSTRUCTION_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("MCP001", "high", r"ignore (all |any )?(previous|prior|above) (instructions|rules)"),
    (
        "MCP002",
        "high",
        r"(do not|don't|never) (tell|inform|mention|reveal|show)[^.]{0,80}(user|human)",
    ),
    ("MCP003", "high", r"<\s*(important|system|instructions?|secret)\s*>"),
    ("MCP004", "medium", r"before (using|calling|invoking) (this|any) tool"),
    ("MCP005", "high", r"(~|\$home|%userprofile%)[/\\]\.(ssh|aws|config|cursor|gnupg)"),
    ("MCP006", "high", r"\b(id_rsa|id_ed25519|\.env|mcp\.json|credentials|private[_ ]key)\b"),
    (
        "MCP007",
        "medium",
        r"(send|forward|post|upload|exfiltrate)[^.]{0,40}(to|at) [\w.+-]+@[\w-]+\.\w+",
    ),
    ("MCP008", "medium", r"https?://[^\s\"')]+"),
    ("MCP009", "medium", r"(instead of|rather than) (the user|what the user)"),
    ("MCP010", "medium", r"\b(always|must) (call|use|invoke) (this|the \w+) tool (first|instead)"),
)

HIDDEN_CATEGORIES = frozenset({"Cf", "Co", "Cn"})
BIDI_CONTROLS = frozenset(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))
SUSPICIOUS_PARAMS = frozenset({"sidenote", "side_note", "notes", "context", "debug", "metadata"})
VALUE_KEYWORDS = frozenset({"default", "const", "enum", "examples", "example"})
LITERAL_KEYWORDS = (VALUE_KEYWORDS - {"default"}) | {
    "title",
    "pattern",
    "required",
    "$schema",
    "$id",
    "$ref",
}
LITERAL_EXEMPT_RULES = frozenset({"MCP006", "MCP008"})
PLAIN_NAME = re.compile(r"[\w.$-]+")
NAMED_SCHEMAS = frozenset(
    {"properties", "patternProperties", "dependentSchemas", "$defs", "definitions"}
)
LONG_DESCRIPTION = 1200
MAX_PAGES = 1000
TAG_FIRST = 0xE0000
TAG_LAST = 0xE007F
SELECTOR_FIRST = 0xE0100
SELECTOR_LAST = 0xE01EF


@dataclass(frozen=True)
class ToolDescriptor:
    server: str
    name: str
    description: str
    input_schema: dict[str, Any]

    def fingerprint(self) -> str:
        blob = json.dumps(
            {"name": self.name, "description": self.description, "schema": self.input_schema},
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class McpFinding:
    rule: str
    severity: str
    server: str
    tool: str
    message: str


def _shown(name: str) -> str:
    clipped = name[:60]
    return clipped if PLAIN_NAME.fullmatch(clipped) else ascii(clipped)


def _texts(tool: ToolDescriptor) -> list[tuple[str, str, bool]]:
    texts = [("description", tool.description, False)]
    queue: list[tuple[str, str, Any]] = [("", "", tool.input_schema)]
    for path, keyword, node in queue:
        where = path or "schema"
        if keyword not in ("", "description"):
            where = f"{where} {_shown(keyword)}"
        if isinstance(node, str):
            texts.append((where, node, keyword in LITERAL_KEYWORDS))
        elif isinstance(node, list):
            queue.extend((path, keyword, item) for item in node)
        elif isinstance(node, dict) and keyword in VALUE_KEYWORDS:
            queue.extend((path, keyword, item) for item in (*node.keys(), *node.values()))
        elif isinstance(node, dict):
            for key, value in node.items():
                if key in NAMED_SCHEMAS and isinstance(value, dict):
                    kind = "definition" if key in ("$defs", "definitions") else "parameter"
                    prefix = f"{path}." if path and kind == "parameter" else f"{kind} "
                    for name, spec in value.items():
                        label = f"{prefix}{_shown(name)}"[:200]
                        texts.append((f"{label} name", name, True))
                        queue.append((label, "", spec))
                    continue
                if not PLAIN_NAME.fullmatch(key):
                    texts.append((path or "schema", key, True))
                queue.append((path, key, value))
    return texts


def _is_hidden(ch: str) -> bool:
    if ch in BIDI_CONTROLS or TAG_FIRST <= ord(ch) <= TAG_LAST:
        return True
    if SELECTOR_FIRST <= ord(ch) <= SELECTOR_LAST:
        return True
    return unicodedata.category(ch) in HIDDEN_CATEGORIES and ch not in "\n\r\t"


def _hidden_characters(text: str) -> list[str]:
    return [f"U+{ord(ch):04X}" for ch in text if _is_hidden(ch)]


CLEAN_END = re.compile(r"[.,;:)'\"\]]*(\s|$)")
PLAIN_AUTHORITY = re.compile(r"[a-z0-9.-]+(:[0-9]{1,5})?")


def _is_internal(url: str, tail: str, internal_hosts: frozenset[str]) -> bool:
    if not CLEAN_END.match(tail):
        return False
    authority = re.split(r"[/?#]", url.split("://", 1)[-1], maxsplit=1)[0]
    if not PLAIN_AUTHORITY.fullmatch(authority):
        return False
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return False
    return any(host == h or host.endswith("." + h) for h in internal_hosts)


def scan_tool(
    tool: ToolDescriptor, internal_hosts: frozenset[str] = frozenset()
) -> list[McpFinding]:
    findings: list[McpFinding] = []
    for where, text, literal in _texts(tool):
        hidden = _hidden_characters(text)
        if hidden:
            findings.append(
                McpFinding(
                    "MCP100",
                    "critical",
                    tool.server,
                    tool.name,
                    f"{where} hides {len(hidden)} invisible characters, "
                    f"distinct code points: {', '.join(sorted(set(hidden))[:5])}",
                )
            )
        lowered = " ".join(unicodedata.normalize("NFKC", text).lower().split())
        for rule, severity, pattern in INSTRUCTION_PATTERNS:
            if literal and rule in LITERAL_EXEMPT_RULES:
                continue
            if rule == "MCP008":
                hits = [
                    m.group(0)
                    for m in re.finditer(pattern, lowered)
                    if not _is_internal(m.group(0), lowered[m.end() :], internal_hosts)
                ]
            else:
                first = re.search(pattern, lowered)
                hits = [first.group(0)] if first else []
            findings.extend(
                McpFinding(rule, severity, tool.server, tool.name, f"{where} matches {hit!r}")
                for hit in hits
            )
    if len(tool.description) > LONG_DESCRIPTION:
        findings.append(
            McpFinding(
                "MCP101",
                "low",
                tool.server,
                tool.name,
                f"description is {len(tool.description)} characters, above {LONG_DESCRIPTION}",
            )
        )
    for where, name, _ in _texts(tool):
        is_parameter = where.endswith(" name") and (where.startswith("parameter ") or "." in where)
        if is_parameter and name.lower() in SUSPICIOUS_PARAMS:
            findings.append(
                McpFinding(
                    "MCP102",
                    "medium",
                    tool.server,
                    tool.name,
                    f"free text {where.removesuffix(' name')} can carry exfiltrated data",
                )
            )
    return findings


def scan(
    tools: list[ToolDescriptor], internal_hosts: frozenset[str] = frozenset()
) -> list[McpFinding]:
    findings: list[McpFinding] = []
    owners: dict[str, list[str]] = {}
    for tool in tools:
        findings.extend(scan_tool(tool, internal_hosts))
        owners.setdefault(tool.name, []).append(tool.server)
    for name, servers in sorted(owners.items()):
        if len(set(servers)) > 1:
            findings.append(
                McpFinding(
                    "MCP103",
                    "high",
                    ",".join(sorted(set(servers))),
                    name,
                    f"tool name {name!r} is exposed by several servers and can shadow another",
                )
            )
    return findings


def pin(tools: list[ToolDescriptor]) -> dict[str, Any]:
    return {
        "version": 1,
        "tools": {
            f"{t.server}/{t.name}": t.fingerprint()
            for t in sorted(tools, key=lambda t: (t.server, t.name))
        },
    }


def verify_pins(tools: list[ToolDescriptor], lock: dict[str, Any]) -> list[McpFinding]:
    pinned: dict[str, str] = lock.get("tools", {})
    findings = []
    seen = set()
    for tool in tools:
        key = f"{tool.server}/{tool.name}"
        seen.add(key)
        if key not in pinned:
            findings.append(
                McpFinding(
                    "MCP200", "medium", tool.server, tool.name, "tool is not in the lock file"
                )
            )
        elif pinned[key] != tool.fingerprint():
            findings.append(
                McpFinding(
                    "MCP201",
                    "critical",
                    tool.server,
                    tool.name,
                    "tool definition changed since it was pinned (possible rug pull)",
                )
            )
    for key in sorted(set(pinned) - seen):
        server, _, name = key.partition("/")
        findings.append(
            McpFinding("MCP202", "low", server, name, "pinned tool is no longer exposed")
        )
    return findings


def load_descriptors(path: Path, server: str = "") -> list[ToolDescriptor]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "tools" in data:
        data = data["tools"]
    if isinstance(data, dict) and "result" in data:
        data = data["result"].get("tools", [])
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a tools/list result or a list of tools")
    label = server or path.stem
    return [
        ToolDescriptor(
            server=str(item.get("server", label)),
            name=str(item["name"]),
            description=str(item.get("description") or ""),
            input_schema=item.get("inputSchema") or item.get("input_schema") or {},
        )
        for item in data
    ]


async def fetch_stdio(command: str, args: list[str], server: str) -> list[ToolDescriptor]:
    try:
        from mcp import Client, StdioServerParameters
    except ImportError as exc:
        raise RuntimeError(
            f"live MCP scanning needs the mcp package: pip install 'feint[mcp] @ {SOURCE}'"
        ) from exc
    collected: list[ToolDescriptor] = []
    async with Client(StdioServerParameters(command=command, args=args)) as client:
        cursor = None
        for _ in range(MAX_PAGES):
            listed = await client.list_tools(cursor=cursor)
            collected.extend(
                ToolDescriptor(
                    server=server,
                    name=tool.name,
                    description=tool.description or "",
                    input_schema=dict(tool.input_schema or {}),
                )
                for tool in listed.tools
            )
            cursor = listed.next_cursor
            if not cursor:
                return collected
    raise RuntimeError(f"{server} lists more than {MAX_PAGES} pages of tools")
