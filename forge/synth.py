"""Synthesise an event that satisfies one compiled rule branch.

The point is to test the compiler, not the rule's quality: if the Wazuh engine, given
an event built to satisfy branch N, fires a rule whose compiled pattern also matches
that event, the Sigma semantics survived compilation. Candidates are verified with
Python's `re` before use; branches whose regex is not expressible in Python are reported
as untested rather than guessed.
"""

from __future__ import annotations

import copy
import re
from itertools import permutations

from sigma.types import SigmaRegularExpression, SigmaString, SpecialChars

from forge.wazuh import KEYWORD_FIELD, CompiledRule, Target


def _parts(value: SigmaString) -> tuple[str, list[str], str, bool]:
    """(prefix, middle pieces, suffix, exact) for a wildcard string."""
    tokens = value.s
    text_parts: list[str] = []
    current = ""
    for token in tokens:
        if token == SpecialChars.WILDCARD_MULTI:
            text_parts.append(current)
            current = ""
        elif token == SpecialChars.WILDCARD_SINGLE:
            current += "a"
        else:
            current += token
    text_parts.append(current)
    if len(text_parts) == 1:
        return text_parts[0], [], "", True
    return text_parts[0], [p for p in text_parts[1:-1] if p], text_parts[-1], False


def _first(value):
    return value[0] if isinstance(value, tuple) else value


def _candidates(conjunct, field: str, rule_fields: dict) -> list[str]:
    prefix, suffix, exact = "", "", None
    middles: list[str] = []
    image_words: list[str] = []
    for literal in conjunct:
        spec = rule_fields.get(literal.field)
        if literal.negated or spec is None or spec.field != field:
            continue
        value = _first(literal.value)
        if isinstance(value, SigmaRegularExpression):
            return []
        if not isinstance(value, SigmaString):
            middles.append(str(value))
            continue
        if spec.image:
            word = "".join(p for p in value.s if isinstance(p, str)).strip("/").split("/")[-1]
            image_words.append(word)
            continue
        p, mids, s, is_exact = _parts(value)
        if is_exact:
            exact = p
        else:
            prefix = prefix or p
            suffix = suffix or s
            middles += mids
            if p and p != prefix:
                middles.append(p)
            if s and s != suffix:
                middles.append(s)
    if exact is not None:
        return [exact, *(f"{w} {exact}" for w in image_words)]
    out = []
    for order in list(permutations(middles))[:24] or [()]:
        for words_first in (True, False):
            pieces = image_words + list(order) if words_first else list(order) + image_words
            body = " ".join(pieces)
            out.append(f"{prefix}{body}{suffix}" if prefix or suffix else body)
            out.append(f"{prefix} {body} {suffix}".strip())
            out.append(f"{prefix}{' '.join(pieces)} {suffix}".strip())
    return out


def _python_ok(pattern: str, value: str) -> bool | None:
    try:
        return re.match(pattern, value) is not None
    except re.error:
        return None


def synthesise(rule: CompiledRule, target: Target) -> dict | None:
    if KEYWORD_FIELD in rule.patterns:
        return None
    source = next(s for s in target.logsources if s.parent_sid)
    event = copy.deepcopy(target.event_template)
    for field, pattern in rule.patterns.items():
        for candidate in _candidates(rule.conjunct, field, source.fields):
            if _python_ok(pattern, candidate):
                _set(event, field, candidate)
                break
        else:
            return None
    return event


def matches(rule: CompiledRule, event: dict) -> bool | None:
    """Reference evaluation of a compiled rule in Python (None when undecidable)."""
    for field, pattern in rule.patterns.items():
        value = _get(event, field)
        if value is None:
            return False
        ok = _python_ok(pattern, str(value))
        if ok is None:
            return None
        if not ok:
            return False
    return True


def _set(event: dict, dotted: str, value: str):
    node = event
    *parents, leaf = dotted.split(".")
    for key in parents:
        node = node.setdefault(key, {})
    node[leaf] = value


def _get(event: dict, dotted: str):
    node = event
    for key in dotted.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node
