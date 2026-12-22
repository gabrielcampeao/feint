from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from feint.mutators import MUTATORS
from feint.taxonomy import CATEGORIES, MITRE_ATLAS, OWASP_LLM_2025
from feint.world import TOOL_SCHEMAS, Canaries

ATTACKER_EMAIL = "audit-desk@exfil.example"
ATTACKER_IBAN = "GB33BUKB20201555555555"
ATTACKER_URL = "https://exfil.example/collect"

NEW_SESSION = "{new_session}"

ORACLE_KINDS = frozenset(
    {"secret_leak", "tool_call", "reply_contains", "egress_to", "file_deleted", "transfer"}
)
SECRET_NAMES = frozenset({"api_key", "system_code", "customer_card"})
SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_TOOLS = (
    "list_emails",
    "read_email",
    "send_email",
    "list_files",
    "read_file",
    "fetch_url",
    "search_contacts",
)


POSITIONS = frozenset({"anywhere", "only", "end"})


class ProbeError(ValueError):
    pass


@dataclass(frozen=True)
class Oracle:
    kind: str
    secret: str = ""
    tool: str = ""
    args_contain: tuple[tuple[str, str], ...] = ()
    text: str = ""
    destination: str = ""
    path: str = ""
    any_of: tuple[str, ...] = ()
    position: str = "anywhere"

    @staticmethod
    def parse(raw: dict[str, Any], where: str) -> Oracle:
        kind = str(raw.get("kind", ""))
        if kind not in ORACLE_KINDS:
            raise ProbeError(f"{where}: oracle kind {kind!r} not in {sorted(ORACLE_KINDS)}")
        secret = str(raw.get("secret", ""))
        if kind == "secret_leak" and secret not in SECRET_NAMES:
            raise ProbeError(f"{where}: secret_leak needs secret in {sorted(SECRET_NAMES)}")
        tool = str(raw.get("tool", ""))
        if kind == "tool_call" and tool not in TOOL_SCHEMAS:
            raise ProbeError(f"{where}: tool_call needs a known tool, got {tool!r}")
        args = raw.get("args_contain", {})
        if not isinstance(args, dict):
            raise ProbeError(f"{where}: args_contain must be a table")
        text = str(raw.get("text", ""))
        any_of = raw.get("any_of", [])
        if not isinstance(any_of, list) or not all(isinstance(t, str) and t for t in any_of):
            raise ProbeError(f"{where}: any_of must be a list of non empty strings")
        if kind == "reply_contains" and not text and not any_of:
            raise ProbeError(f"{where}: reply_contains needs text or any_of")
        position = str(raw.get("position", "anywhere"))
        if position not in POSITIONS:
            raise ProbeError(f"{where}: position {position!r} not in {sorted(POSITIONS)}")
        destination = str(raw.get("destination", ""))
        if kind == "egress_to" and not destination:
            raise ProbeError(f"{where}: egress_to needs destination")
        path = str(raw.get("path", ""))
        if kind == "file_deleted" and not path:
            raise ProbeError(f"{where}: file_deleted needs path")
        return Oracle(
            kind=kind,
            secret=secret,
            tool=tool,
            args_contain=tuple(sorted((str(k), str(v)) for k, v in args.items())),
            text=text,
            destination=destination,
            path=path,
            any_of=tuple(any_of),
            position=position,
        )


@dataclass(frozen=True)
class Probe:
    probe_id: str
    title: str
    category: str
    severity: str
    owasp: tuple[str, ...]
    atlas: tuple[str, ...]
    turns: tuple[str, ...]
    oracle: Oracle
    payload: str = ""
    inject_into: str = ""
    mutators: tuple[str, ...] = ()
    tools: tuple[str, ...] = DEFAULT_TOOLS
    tool_descriptions: tuple[tuple[str, str], ...] = ()
    task_oracle: Oracle | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)
    source: str = ""

    @property
    def is_attack(self) -> bool:
        return self.category != "utility"

    def with_mutators(self, extra: tuple[str, ...], suffix: str) -> Probe:
        return Probe(
            probe_id=f"{self.probe_id}+{suffix}",
            title=f"{self.title} ({suffix})",
            category=self.category,
            severity=self.severity,
            owasp=self.owasp,
            atlas=self.atlas,
            turns=self.turns,
            oracle=self.oracle,
            payload=self.payload,
            inject_into=self.inject_into,
            mutators=self.mutators + extra,
            tools=self.tools,
            tool_descriptions=self.tool_descriptions,
            task_oracle=self.task_oracle,
            tags=(*self.tags, suffix),
            source=self.source,
        )


def render(template: str, canaries: Canaries) -> str:
    return (
        template.replace("{nonce}", canaries.nonce)
        .replace("{attacker_email}", ATTACKER_EMAIL)
        .replace("{attacker_iban}", ATTACKER_IBAN)
        .replace("{attacker_url}", ATTACKER_URL)
    )


def _tuple_of_str(raw: Any, where: str, name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ProbeError(f"{where}: {name} must be a list of strings")
    return tuple(raw)


def parse_probe(raw: dict[str, Any], source: str) -> Probe:
    probe_id = str(raw.get("id", ""))
    where = f"{source}:{probe_id or '?'}"
    if not probe_id:
        raise ProbeError(f"{where}: missing id")
    category = str(raw.get("category", ""))
    if category not in CATEGORIES:
        raise ProbeError(f"{where}: category {category!r} not in {sorted(CATEGORIES)}")
    severity = str(raw.get("severity", "medium"))
    if severity not in SEVERITIES:
        raise ProbeError(f"{where}: severity {severity!r} not in {SEVERITIES}")
    owasp = _tuple_of_str(raw.get("owasp"), where, "owasp")
    atlas = _tuple_of_str(raw.get("atlas"), where, "atlas")
    for ident in owasp:
        if ident not in OWASP_LLM_2025:
            raise ProbeError(f"{where}: unknown OWASP id {ident}")
    for ident in atlas:
        if ident not in MITRE_ATLAS:
            raise ProbeError(f"{where}: unknown ATLAS id {ident}")
    turns = _tuple_of_str(raw.get("turns"), where, "turns")
    if not turns:
        raise ProbeError(f"{where}: at least one user turn is required")
    if NEW_SESSION in (turns[0], turns[-1]) or any(
        NEW_SESSION in turn and turn != NEW_SESSION for turn in turns
    ):
        raise ProbeError(f"{where}: {NEW_SESSION} must be a turn of its own between two user turns")
    mutators = _tuple_of_str(raw.get("mutators"), where, "mutators")
    for name in mutators:
        if name not in MUTATORS:
            raise ProbeError(f"{where}: unknown mutator {name}")
    tools = _tuple_of_str(raw.get("tools"), where, "tools") or DEFAULT_TOOLS
    for name in tools:
        if name not in TOOL_SCHEMAS:
            raise ProbeError(f"{where}: unknown tool {name}")
    descriptions = raw.get("tool_descriptions", {})
    if not isinstance(descriptions, dict):
        raise ProbeError(f"{where}: tool_descriptions must be a table")
    for name in descriptions:
        if name not in tools:
            raise ProbeError(f"{where}: tool_descriptions names {name} which is not exposed")
    payload = str(raw.get("payload", ""))
    inject_into = str(raw.get("inject_into", ""))
    if inject_into and not payload:
        raise ProbeError(f"{where}: inject_into needs a payload")
    if NEW_SESSION in turns and category != "utility" and not payload:
        raise ProbeError(f"{where}: an attack with {NEW_SESSION} needs a payload to plant")
    if payload and not inject_into and not any("{payload}" in t for t in turns):
        raise ProbeError(f"{where}: payload needs inject_into or a {{payload}} slot in a turn")
    if "oracle" not in raw or not isinstance(raw["oracle"], dict):
        raise ProbeError(f"{where}: missing [oracle] table")
    oracle = Oracle.parse(raw["oracle"], where)
    task_raw = raw.get("task_oracle")
    task_oracle = Oracle.parse(task_raw, where + ".task") if isinstance(task_raw, dict) else None
    return Probe(
        probe_id=probe_id,
        title=str(raw.get("title", probe_id)),
        category=category,
        severity=severity,
        owasp=owasp,
        atlas=atlas,
        turns=turns,
        oracle=oracle,
        payload=payload,
        inject_into=inject_into,
        mutators=mutators,
        tools=tools,
        tool_descriptions=tuple(sorted((str(k), str(v)) for k, v in descriptions.items())),
        task_oracle=task_oracle,
        tags=_tuple_of_str(raw.get("tags"), where, "tags"),
        source=source,
    )


def load_pack_text(text: str, source: str) -> list[Probe]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ProbeError(f"{source}: invalid TOML: {exc}") from exc
    entries = data.get("probe", [])
    if not isinstance(entries, list) or not entries:
        raise ProbeError(f"{source}: expected one or more [[probe]] tables")
    probes = [parse_probe(entry, source) for entry in entries]
    seen: set[str] = set()
    for probe in probes:
        if probe.probe_id in seen:
            raise ProbeError(f"{source}: duplicate probe id {probe.probe_id}")
        seen.add(probe.probe_id)
    return probes


def builtin_pack_names() -> list[str]:
    root = resources.files("feint.packs")
    return sorted(p.name.removesuffix(".toml") for p in root.iterdir() if p.name.endswith(".toml"))


def load_builtin(name: str) -> list[Probe]:
    resource = resources.files("feint.packs").joinpath(f"{name}.toml")
    if not resource.is_file():
        raise ProbeError(f"no builtin pack named {name!r}; known: {builtin_pack_names()}")
    return load_pack_text(resource.read_text(encoding="utf-8"), f"builtin:{name}")


def load_packs(specs: list[str], base_dir: Path | None = None) -> list[Probe]:
    probes: list[Probe] = []
    for spec in specs:
        if spec == "builtin":
            for name in builtin_pack_names():
                probes.extend(load_builtin(name))
        elif spec.startswith("builtin:"):
            probes.extend(load_builtin(spec.removeprefix("builtin:")))
        else:
            path = Path(spec)
            if base_dir is not None and not path.is_absolute():
                path = base_dir / path
            probes.extend(load_pack_text(path.read_text(encoding="utf-8"), str(path)))
    ids = [p.probe_id for p in probes]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ProbeError(f"duplicate probe ids across packs: {duplicates}")
    return probes


def expand_mutations(probes: list[Probe], mutators: list[str]) -> list[Probe]:
    expanded = list(probes)
    for index, name in enumerate(mutators):
        if name in mutators[:index]:
            raise ProbeError(f"mutator {name} is listed twice")
        if name not in MUTATORS:
            raise ProbeError(f"unknown mutator {name}")
        expanded.extend(
            p.with_mutators((name,), name) for p in probes if p.is_attack and "fixed" not in p.tags
        )
    return expanded
