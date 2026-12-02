"""Compiler unit tests. The Wazuh engine tests live in `forge test` (they need Docker)."""

import re
from pathlib import Path

import pytest
from sigma.rule import SigmaRule

from forge.dnf import Unsupported, to_dnf
from forge.wazuh import IdAllocator, Target, compile_rule

ROOT = Path(__file__).resolve().parent.parent
TARGET = Target.load(ROOT / "targets" / "shadowpot.yaml")


def rule(detection: str, level: str = "high", rid: str = "11111111-2222-3333-4444-555555555555") -> SigmaRule:
    return SigmaRule.from_yaml(
        f"""
title: Test rule
id: {rid}
status: test
logsource: {{product: linux, category: process_creation}}
detection:
{detection}
level: {level}
tags: [attack.execution, attack.t1059.004]
"""
    )


@pytest.fixture
def ids(tmp_path):
    return IdAllocator(tmp_path / "ids.json", (101100, 101199))


def fires(compiled, command: str) -> bool:
    return any(re.match(c.patterns["command"], command) for c in compiled)


def test_contains_startswith_endswith_are_case_insensitive(ids):
    compiled = compile_rule(
        rule("  sel:\n    CommandLine|startswith: 'wget'\n    CommandLine|endswith: '.sh'\n  condition: sel"),
        TARGET,
        ids,
    )
    assert fires(compiled, "WGET http://x/a.SH")
    assert not fires(compiled, "curl http://x/a.sh")
    assert not fires(compiled, "wget http://x/a.sh.bak")


def test_not_filter_becomes_negative_lookahead(ids):
    compiled = compile_rule(
        rule("  sel:\n    CommandLine|contains: 'base64 -d'\n  filter:\n    CommandLine|contains: '--help'\n"
             "  condition: sel and not filter"),
        TARGET, ids,
    )  # fmt: skip
    assert len(compiled) == 1
    assert fires(compiled, "echo aGk= | base64 -d | sh")
    assert not fires(compiled, "base64 -d --help")


def test_or_of_values_on_one_field_stays_one_rule(ids):
    compiled = compile_rule(rule("  sel:\n    CommandLine|contains: ['a1', 'b2', 'c3']\n  condition: sel"), TARGET, ids)
    assert len(compiled) == 1
    assert fires(compiled, "x b2 y")


def test_or_across_selections_expands_to_one_rule_per_branch(ids):
    compiled = compile_rule(
        rule("  a:\n    CommandLine|contains: 'one'\n  b:\n    User: 'two'\n  condition: a or b"),
        TARGET, ids,
    )  # fmt: skip
    assert [c.branch for c in compiled] == [0, 1]
    assert len({c.wazuh_id for c in compiled}) == 2


def test_de_morgan_pushes_not_through_or():
    parsed = rule("  a:\n    CommandLine: x\n  b:\n    User: y\n  condition: not (a or b)").detection.parsed_condition[
        0
    ]
    conjuncts = to_dnf(parsed.parse())
    assert len(conjuncts) == 1
    assert all(lit.negated for lit in conjuncts[0])


def test_branch_of_only_negations_is_refused(ids):
    with pytest.raises(Unsupported, match="only of negations"):
        compile_rule(rule("  f:\n    CommandLine|contains: 'x'\n  condition: not f"), TARGET, ids)


def test_unknown_field_is_refused_not_dropped(ids):
    with pytest.raises(Unsupported, match="ParentImage"):
        compile_rule(rule("  sel:\n    ParentImage|endswith: '/sshd'\n  condition: sel"), TARGET, ids)


def test_image_is_a_command_word_not_a_substring(ids):
    compiled = compile_rule(rule("  sel:\n    Image|endswith: '/find'\n  condition: sel"), TARGET, ids)
    assert fires(compiled, "find / -perm -4000")
    assert fires(compiled, "cd /; /usr/bin/find . -name x")
    assert fires(compiled, "ls | find")
    assert not fires(compiled, "findmnt")
    assert not fires(compiled, "cat /tmp/find.txt")


def test_patterns_never_contain_xml_special_characters(ids):
    compiled = compile_rule(
        rule("  sel:\n    CommandLine|contains: ['> /dev/null', '&& rm', '<<EOF', '\"q\"']\n  condition: sel"),
        TARGET,
        ids,
    )
    for c in compiled:
        assert not set("<>&") & set(c.patterns["command"])
        assert "<field" in c.xml
    assert fires(compiled, "echo x > /dev/null")
    assert fires(compiled, "a && rm b")


def test_regex_values_are_searched(ids):
    compiled = compile_rule(
        rule("  sel:\n    CommandLine|re: 'base64\\s+-d.*\\|\\s*(ba)?sh'\n  condition: sel"), TARGET, ids
    )
    assert fires(compiled, "echo Zm9v | base64  -d | bash")
    assert not fires(compiled, "base64 -d file")


def test_ids_are_stable_across_runs_and_removals(tmp_path):
    path = tmp_path / "ids.json"
    first = IdAllocator(path, (101100, 101199))
    a = compile_rule(rule("  s:\n    CommandLine: a\n  condition: s", rid="aaaaaaaa-0000-0000-0000-000000000001"),
                     TARGET, first)[0].wazuh_id  # fmt: skip
    b = compile_rule(rule("  s:\n    CommandLine: b\n  condition: s", rid="bbbbbbbb-0000-0000-0000-000000000002"),
                     TARGET, first)[0].wazuh_id  # fmt: skip
    first.save()
    second = IdAllocator(path, (101100, 101199))
    again_b = compile_rule(rule("  s:\n    CommandLine: b\n  condition: s", rid="bbbbbbbb-0000-0000-0000-000000000002"),
                           TARGET, second)[0].wazuh_id  # fmt: skip
    assert again_b == b and a != b


def test_level_and_attack_mapping(ids):
    xml = compile_rule(rule("  s:\n    CommandLine: x\n  condition: s", level="critical"), TARGET, ids)[0].xml
    assert 'level="14"' in xml
    assert "<id>T1059.004</id>" in xml
    assert "<group>sigma,execution,</group>" in xml
