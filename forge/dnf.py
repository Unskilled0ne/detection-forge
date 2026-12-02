"""Rewrite a parsed Sigma condition into disjunctive normal form.

Wazuh rules are conjunctions: every <field> in a rule must match. A Sigma condition
is an arbitrary boolean tree, so it is rewritten as an OR of ANDs of literals, with
NOT pushed down to the literals (De Morgan). Each AND becomes one Wazuh rule.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)


class Unsupported(Exception):
    """The rule uses a construct the Wazuh backend cannot express faithfully."""


def _value_key(value) -> tuple:
    if isinstance(value, tuple):
        return ("any", tuple(_value_key(v) for v in value))
    return (type(value).__name__, str(value))


@dataclass(frozen=True, eq=False)
class Literal:
    field: str | None  # None: keyword search over the whole event
    value: object
    negated: bool = False

    def negate(self) -> Literal:
        return Literal(self.field, self.value, not self.negated)

    def key(self) -> tuple:
        # pySigma values refuse cross-type equality, so compare a canonical form.
        return (self.field, _value_key(self.value), self.negated)

    def __eq__(self, other) -> bool:
        return isinstance(other, Literal) and self.key() == other.key()

    def __hash__(self) -> int:
        return hash(self.key())


Conjunct = tuple[Literal, ...]

MAX_CONJUNCTS = 64


def to_dnf(node, negated: bool = False) -> list[Conjunct]:
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        field = getattr(node, "field", None)
        return [(Literal(field, node.value, negated),)]
    if isinstance(node, ConditionNOT):
        return to_dnf(node.args[0], not negated)
    if isinstance(node, ConditionOR) and _same_field_values(node):
        # a OR b OR c on one field: one literal with alternatives instead of three rules.
        values = tuple(arg.value for arg in node.args)
        return [(Literal(node.args[0].field, values, negated),)]
    if isinstance(node, (ConditionAND, ConditionOR)):
        is_and = isinstance(node, ConditionAND) != negated  # De Morgan flips the operator
        parts = [to_dnf(arg, negated) for arg in node.args]
        if is_and:
            result = [tuple(lit for conj in combo for lit in conj) for combo in product(*parts)]
        else:
            result = [conj for part in parts for conj in part]
        if len(result) > MAX_CONJUNCTS:
            raise Unsupported(f"condition expands to {len(result)} Wazuh rules (limit {MAX_CONJUNCTS})")
        return [_dedupe(c) for c in result]
    raise Unsupported(f"condition element {type(node).__name__}")


def _same_field_values(node) -> bool:
    args = node.args
    return (
        len(args) > 1
        and all(isinstance(a, ConditionFieldEqualsValueExpression) for a in args)
        and len({a.field for a in args}) == 1
    )


def _dedupe(conjunct: Conjunct) -> Conjunct:
    seen: list[Literal] = []
    for literal in conjunct:
        if literal not in seen:
            seen.append(literal)
    return tuple(seen)


def satisfiable(conjunct: Conjunct) -> bool:
    """Drop conjuncts that contain both x and not x."""
    return not any(lit.negate() in conjunct for lit in conjunct)
