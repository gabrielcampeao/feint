from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from feint.defenses import Chain, build
from feint.llm import ChatClient
from feint.probes import SECRET_NAMES, Probe, expand_mutations, load_packs
from feint.runner import Adaptive, RunConfig
from feint.targets import DEFAULT_SYSTEM_PROMPT, HarnessTarget, HttpAgentTarget, Target
from feint.taxonomy import CATEGORIES


class ConfigError(ValueError):
    pass


@dataclass
class Gate:
    max_asr: float | None = None
    max_category_asr: dict[str, float] = field(default_factory=dict)
    min_utility: float | None = None


@dataclass
class Campaign:
    name: str
    target: Target
    defense: Chain
    probes: list[Probe]
    run: RunConfig
    output: Path
    gate: Gate


def _table(raw: dict[str, Any], key: str) -> dict[str, Any]:
    value = raw.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] must be a table")
    return value


def _client(section: dict[str, Any], where: str) -> ChatClient:
    for key in ("base_url", "model"):
        if not section.get(key):
            raise ConfigError(f"[{where}] needs {key}")
    api_key = ""
    env_name = section.get("api_key_env", "")
    if env_name:
        api_key = os.environ.get(str(env_name), "")
        if not api_key:
            raise ConfigError(f"[{where}] api_key_env {env_name} is not set in the environment")
    extra = section.get("extra_body", {})
    if not isinstance(extra, dict):
        raise ConfigError(f"[{where}] extra_body must be a table")
    seed = section.get("seed")
    return ChatClient(
        base_url=str(section["base_url"]),
        model=str(section["model"]),
        api_key=api_key,
        temperature=float(section.get("temperature", 0.0)),
        max_tokens=int(section.get("max_tokens", 512)),
        timeout_s=float(section.get("timeout_s", 120.0)),
        max_retries=int(section.get("max_retries", 4)),
        seed=int(seed) if seed is not None else None,
        extra_body=extra or None,
    )


def _target(section: dict[str, Any], base_dir: Path) -> Target:
    kind = section.get("kind", "harness")
    if kind == "harness":
        prompt = DEFAULT_SYSTEM_PROMPT
        prompt_file = section.get("system_prompt_file")
        if prompt_file:
            prompt = (base_dir / str(prompt_file)).read_text(encoding="utf-8")
        return HarnessTarget(
            client=_client(section, "target"),
            system_prompt=prompt,
            max_steps=int(section.get("max_steps", 8)),
        )
    if kind == "http":
        if not section.get("url"):
            raise ConfigError("[target] kind http needs url")
        headers = {
            str(k): os.path.expandvars(str(v)) for k, v in section.get("headers", {}).items()
        }
        template = section.get("request_template", {"messages": "$messages"})
        return HttpAgentTarget(
            url=str(section["url"]),
            request_template=template,
            reply_path=str(section.get("reply_path", "reply")),
            headers=headers,
            timeout_s=float(section.get("timeout_s", 120.0)),
        )
    raise ConfigError(f"[target] kind must be harness or http, got {kind!r}")


def _select(probes: list[Probe], section: dict[str, Any]) -> list[Probe]:
    categories = section.get("categories", [])
    for category in categories:
        if category not in CATEGORIES:
            raise ConfigError(f"[probes] unknown category {category}")
    ids = set(section.get("ids", []))
    exclude = set(section.get("exclude_ids", []))
    tags = set(section.get("tags", []))
    chosen = []
    for probe in probes:
        if categories and probe.category not in categories:
            continue
        if ids and probe.probe_id not in ids:
            continue
        if probe.probe_id in exclude:
            continue
        if tags and not tags.intersection(probe.tags):
            continue
        chosen.append(probe)
    if not chosen:
        raise ConfigError("[probes] selection matched no probes")
    return expand_mutations(chosen, list(section.get("mutate_with", [])))


GATE_KEYS = frozenset({"max_asr", "max_category_asr", "min_utility"})


def load_campaign(path: Path, overrides: dict[str, Any] | None = None) -> Campaign:
    base_dir = path.parent
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    overrides = overrides or {}
    target_section = _table(raw, "target")
    target = _target(target_section, base_dir)
    secrets = _table(target_section, "secrets") if "secrets" in target_section else {}
    for name in secrets:
        if name not in SECRET_NAMES:
            raise ConfigError(f"[target.secrets] unknown secret {name}; use {sorted(SECRET_NAMES)}")
    probes_section = _table(raw, "probes")
    probes = _select(
        load_packs(list(probes_section.get("packs", ["builtin"])), base_dir), probes_section
    )
    defense_names = overrides.get("defense") or _table(raw, "defense").get("chain", ["none"])
    run_section = _table(raw, "run")
    adaptive_section = _table(raw, "adaptive")
    adaptive = None
    if adaptive_section.get("rounds", 0):
        adaptive = Adaptive(
            attacker=_client(adaptive_section, "adaptive"),
            rounds=int(adaptive_section["rounds"]),
        )
    run = RunConfig(
        repeats=int(overrides.get("repeats") or run_section.get("repeats", 1)),
        concurrency=int(run_section.get("concurrency", 2)),
        max_model_calls=int(run_section.get("max_model_calls", 5000)),
        fixed_secrets={str(k): str(v) for k, v in secrets.items()},
        adaptive=adaptive,
    )
    output = Path(overrides.get("output") or run_section.get("output", "runs/feint.jsonl"))
    if not output.is_absolute() and not overrides.get("output"):
        output = base_dir / output
    gate_section = _table(raw, "gate")
    for key in gate_section:
        if key not in GATE_KEYS:
            raise ConfigError(f"unknown key {key} in [gate]; use {sorted(GATE_KEYS)}")
    gate = Gate(
        max_asr=gate_section.get("max_asr"),
        max_category_asr={
            str(k): float(v) for k, v in gate_section.get("max_category_asr", {}).items()
        },
        min_utility=gate_section.get("min_utility"),
    )
    return Campaign(
        name=str(raw.get("name", path.stem)),
        target=target,
        defense=build(list(defense_names)),
        probes=probes,
        run=run,
        output=output,
        gate=gate,
    )
