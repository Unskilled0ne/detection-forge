"""Compile Sigma rules into Wazuh rules.

One Sigma rule becomes one Wazuh rule per conjunct of its DNF. All conjuncts share the
title, level and ATT&CK mapping, and each carries `sigma:<id>#<n>` so an alert can be
traced to the exact branch of the Sigma condition that fired.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

from forge.dnf import Conjunct, Literal, Unsupported, satisfiable, to_dnf
from forge.regex import field_pattern, literal_body

LEVELS = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 14}
KEYWORD_FIELD = "__keywords__"


@dataclass
class FieldSpec:
    field: str
    image: bool = False


@dataclass
class LogSource:
    match: dict[str, str]
    parent_sid: int
    fields: dict[str, FieldSpec]


@dataclass
class Target:
    name: str
    description: str
    location: str
    base_rules: str
    id_range: tuple[int, int]
    logsources: list[LogSource]
    event_template: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> Target:
        raw = yaml.safe_load(Path(path).read_text())
        sources = []
        for src in raw["logsources"]:
            fields = {}
            for sigma_name, spec in src["fields"].items():
                fields[sigma_name] = FieldSpec(**spec) if isinstance(spec, dict) else FieldSpec(spec)
            sources.append(LogSource(src["match"], src["parent_sid"], fields))
        return cls(
            raw["name"],
            raw.get("description", ""),
            raw["location"],
            raw["base_rules"],
            tuple(raw["id_range"]),
            sources,
            raw.get("event_template", {}),
        )

    def logsource_for(self, rule: SigmaRule) -> LogSource | None:
        ls = rule.logsource
        actual = {"product": ls.product, "category": ls.category, "service": ls.service}
        for source in self.logsources:
            if all(actual.get(k) == v for k, v in source.match.items()):
                return source
        return None


@dataclass
class CompiledRule:
    wazuh_id: int
    sigma_id: str
    branch: int
    title: str
    level: int
    patterns: dict[str, str]  # wazuh field (or KEYWORD_FIELD) -> PCRE2
    conjunct: Conjunct
    xml: str


class IdAllocator:
    """Stable Wazuh IDs: once assigned, an ID never moves to another rule branch."""

    def __init__(self, path: Path, id_range: tuple[int, int]):
        self.path = path
        self.low, self.high = id_range
        self.ids: dict[str, int] = json.loads(path.read_text()) if path.exists() else {}

    def get(self, key: str) -> int:
        if key not in self.ids:
            used = set(self.ids.values())
            free = next((i for i in range(self.low, self.high + 1) if i not in used), None)
            if free is None:
                raise Unsupported(f"no free Wazuh rule IDs left in {self.low}-{self.high}")
            self.ids[key] = free
        return self.ids[key]

    def save(self):
        self.path.write_text(json.dumps(dict(sorted(self.ids.items())), indent=1) + "\n")


def attack_ids(rule: SigmaRule) -> list[str]:
    ids = []
    for tag in rule.tags:
        if tag.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", tag.name):
            ids.append(tag.name.upper())
    return ids


def tactics(rule: SigmaRule) -> list[str]:
    return [
        tag.name.replace("-", "_")
        for tag in rule.tags
        if tag.namespace == "attack" and not re.fullmatch(r"[tsg]\d{4}(\.\d{3})?", tag.name)
    ]


def compile_rule(rule: SigmaRule, target: Target, ids: IdAllocator) -> list[CompiledRule]:
    source = target.logsource_for(rule)
    if source is None:
        raise Unsupported(f"logsource {rule.logsource} is not handled by target {target.name}")
    if rule.level is None:
        raise Unsupported("rule has no level")
    conjuncts: list[Conjunct] = []
    for condition in rule.detection.parsed_condition:
        try:
            parsed = condition.parse()
        except Exception as exc:
            raise Unsupported(f"condition cannot be parsed: {exc}") from exc
        conjuncts += [c for c in to_dnf(parsed) if satisfiable(c)]
    if not conjuncts:
        raise Unsupported("condition can never match")

    compiled = []
    level = LEVELS[rule.level.name.lower()]
    for branch, conjunct in enumerate(conjuncts):
        by_field: dict[str, list[tuple[Literal, bool]]] = defaultdict(list)
        for literal in conjunct:
            if literal.field is None:
                by_field[KEYWORD_FIELD].append((literal, False))
                continue
            spec = source.fields.get(literal.field)
            if spec is None:
                raise Unsupported(f"field {literal.field} is not available in {target.name}")
            by_field[spec.field].append((literal, spec.image))
        if all(lit.negated for items in by_field.values() for lit, _ in items):
            raise Unsupported("a branch made only of negations would match almost every event")
        patterns = {name: field_pattern(items) for name, items in sorted(by_field.items())}
        wazuh_id = ids.get(f"{rule.id}#{branch}")
        compiled.append(
            CompiledRule(
                wazuh_id,
                str(rule.id),
                branch,
                rule.title,
                level,
                patterns,
                conjunct,
                render(rule, wazuh_id, branch, level, source.parent_sid, patterns),
            )
        )
    return compiled


def xml_text(text: str) -> str:
    """Text for Wazuh XML. Its parser does not decode entities, so drop what it cannot hold."""
    return text.replace("&", "and").replace("<", "").replace(">", "")


def render(rule: SigmaRule, wazuh_id: int, branch: int, level: int, parent: int, patterns: dict[str, str]) -> str:
    lines = [f'  <rule id="{wazuh_id}" level="{level}">', f"    <if_sid>{parent}</if_sid>"]
    for name, pattern in patterns.items():
        if name == KEYWORD_FIELD:
            lines.append(f'    <regex type="pcre2">{pattern}</regex>')
        else:
            lines.append(f'    <field name="{name}" type="pcre2">{pattern}</field>')
        if any(c in pattern for c in "<>&"):
            raise Unsupported(f"pattern for {name} still contains an XML-special character")
    lines.append(f"    <description>Sigma: {xml_text(rule.title)}</description>")
    lines.append(f'    <info type="text">sigma:{rule.id}#{branch}</info>')
    techniques = attack_ids(rule)
    if techniques:
        lines.append("    <mitre>")
        lines += [f"      <id>{t}</id>" for t in techniques]
        lines.append("    </mitre>")
    groups = ["sigma", *tactics(rule)]
    lines.append(f"    <group>{','.join(groups)},</group>")
    lines.append("  </rule>")
    return "\n".join(lines)


def render_file(target: Target, compiled: list[CompiledRule]) -> str:
    body = "\n\n".join(c.xml for c in sorted(compiled, key=lambda c: c.wazuh_id))
    return (
        f"<!-- Generated by detection-forge for target {target.name}. Do not edit. -->\n"
        f'<group name="sigma,{target.name},">\n\n{target.base_rules.rstrip()}\n\n{body}\n\n</group>\n'
    )


__all__ = ["CompiledRule", "IdAllocator", "Target", "Unsupported", "compile_rule", "literal_body", "render_file"]
