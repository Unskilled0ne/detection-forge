"""detection-forge: compile Sigma to Wazuh and prove the result in a real engine.

forge fetch      download SigmaHQ at the commit pinned in sources.yaml
forge compile    write dist/<target>_sigma_rules.xml and a conversion report
forge test       compile, then replay synthesised, hand-written and benign events
                 through a throwaway Wazuh manager and write an ATT&CK layer
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import tarfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

from forge import synth
from forge.harness import WazuhManager
from forge.wazuh import CompiledRule, IdAllocator, Target, Unsupported, compile_rule, render_file

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache"


@dataclass
class Build:
    target: Target
    compiled: list[CompiledRule] = field(default_factory=list)
    rules: dict[str, SigmaRule] = field(default_factory=dict)
    origin: dict[str, str] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def load_sources() -> dict:
    return yaml.safe_load((ROOT / "sources.yaml").read_text())


def fetch(_args) -> int:
    sources = load_sources()["sigmahq"]
    dest = CACHE / f"sigmahq-{sources['commit'][:12]}"
    if dest.exists():
        print(f"already fetched: {dest}")
        return 0
    url = f"https://codeload.github.com/SigmaHQ/sigma/tar.gz/{sources['commit']}"
    print(f"downloading SigmaHQ {sources['commit'][:12]}")
    data = urllib.request.urlopen(url, timeout=120).read()
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        members = []
        for member in tar.getmembers():
            parts = member.name.split("/", 1)
            if len(parts) < 2 or not (parts[1].startswith("rules/") or parts[1].startswith("LICENSE")):
                continue
            if not (member.isfile() or member.isdir()) or ".." in member.name:
                continue
            member.name = parts[1]
            members.append(member)
        dest.mkdir(parents=True)
        tar.extractall(dest, members=members, filter="data")
    print(f"fetched {sum(1 for _ in dest.rglob('*.yml'))} rules into {dest}")
    return 0


def rule_files() -> list[tuple[Path, str]]:
    sources = load_sources()
    files = [(p, "custom") for p in sorted((ROOT / "rules").rglob("*.yml"))]
    upstream = CACHE / f"sigmahq-{sources['sigmahq']['commit'][:12]}"
    if upstream.exists():
        for pattern in sources["sigmahq"]["include"]:
            files += [(p, "sigmahq") for p in sorted(upstream.glob(pattern))]
    else:
        print("note: SigmaHQ rules not fetched; run `forge fetch`", file=sys.stderr)
    return files


def build(target_path: Path) -> Build:
    target = Target.load(target_path)
    ids = IdAllocator(ROOT / "ids" / f"{target.name}.json", target.id_range)
    result = Build(target)
    excluded = set(load_sources()["sigmahq"].get("exclude", []))
    for path, origin in rule_files():
        try:
            rule = SigmaRule.from_yaml(path.read_text())
        except Exception as exc:  # noqa: BLE001 - malformed upstream rule
            result.skipped.append((path.name, f"invalid Sigma: {exc}"))
            continue
        if str(rule.id) in excluded:
            result.skipped.append((path.name, "excluded in sources.yaml"))
            continue
        if rule.status and rule.status.name.lower() in ("deprecated", "unsupported"):
            result.skipped.append((path.name, f"status {rule.status.name.lower()}"))
            continue
        if target.logsource_for(rule) is None:
            continue
        try:
            compiled = compile_rule(rule, target, ids)
        except Unsupported as exc:
            result.skipped.append((path.name, str(exc)))
            continue
        result.compiled += compiled
        result.rules[str(rule.id)] = rule
        result.origin[str(rule.id)] = origin
    ids.save()
    return result


def compile_cmd(args) -> int:
    result = build(Path(args.target))
    out = ROOT / "dist" / f"{result.target.name}_sigma_rules.xml"
    out.parent.mkdir(exist_ok=True)
    out.write_text(render_file(result.target, result.compiled))
    report = {
        "target": result.target.name,
        "sigma_rules": len(result.rules),
        "wazuh_rules": len(result.compiled),
        "skipped": [{"rule": n, "reason": r} for n, r in result.skipped],
    }
    (ROOT / "dist" / f"{result.target.name}_report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(result.rules)} Sigma rules -> {len(result.compiled)} Wazuh rules in {out.relative_to(ROOT)}")
    print(f"{len(result.skipped)} skipped (see dist/{result.target.name}_report.json)")
    return 0


def _load_cases(target: Target) -> tuple[list[dict], list[str]]:
    cases = []
    for path in sorted((ROOT / "tests" / "events").glob("*.yaml")):
        for case in yaml.safe_load(path.read_text()):
            case["suite"] = path.stem
            cases.append(case)
    benign = (ROOT / "tests" / "benign_commands.txt").read_text().splitlines()
    return cases, [c for c in benign if c.strip() and not c.startswith("#")]


def _event(target: Target, command: str) -> dict:
    event = json.loads(json.dumps(target.event_template))
    event["command"] = command
    return event


def test_cmd(args) -> int:
    result = build(Path(args.target))
    target = result.target
    by_id = {c.wazuh_id: c for c in result.compiled}
    by_sigma: dict[str, list[CompiledRule]] = {}
    for c in result.compiled:
        by_sigma.setdefault(c.sigma_id, []).append(c)

    synthetic, untested = [], []
    for c in result.compiled:
        event = synth.synthesise(c, target)
        (synthetic if event else untested).append((c, event))
    cases, benign = _load_cases(target)
    hand = [(case, _event(target, cmd), True) for case in cases for cmd in case.get("match", [])]
    hand += [(case, _event(target, cmd), False) for case in cases for cmd in case.get("no_match", [])]
    benign_events = [_event(target, cmd) for cmd in benign]

    events = [e for _, e in synthetic] + [e for _, e, _ in hand] + benign_events
    with WazuhManager(render_file(target, result.compiled)) as manager:
        verdicts = manager.classify(events, target.location)

    failures: list[str] = []
    passed_rules: set[str] = set()
    i = 0
    for c, event in synthetic:
        got = verdicts[i]
        i += 1
        fired = by_id.get(got[0]) if got else None
        if fired is None or not synth.matches(fired, event):
            failures.append(f"compiler: {c.title} #{c.branch} -> {got} for {event['command']!r}")
        else:
            passed_rules.add(c.sigma_id)
    for case, event, should_match in hand:
        got = verdicts[i]
        i += 1
        expected = {c.wazuh_id for c in by_sigma.get(case["sigma_id"], [])}
        hit = bool(got and got[0] in expected)
        if hit != should_match:
            verb = "missed" if should_match else "false positive on"
            failures.append(f"{case['suite']}: {case['name']} {verb} {event['command']!r} (got {got})")
    hunting_hits = 0
    for event in benign_events:
        got = verdicts[i]
        i += 1
        if got and got[0] in by_id:
            # Informational and low rules are hunting rules: recon such as `uname -a` is
            # exactly what they describe. Medium and above must stay quiet on benign input.
            if by_id[got[0]].level >= 8:
                failures.append(f"benign: {by_id[got[0]].title} fired on {event['command']!r}")
            else:
                hunting_hits += 1

    write_layer(result, passed_rules)
    print(f"Sigma rules compiled:      {len(result.rules)} ({len(result.compiled)} Wazuh rules)")
    print(
        f"Branches proven in Wazuh:  {len(synthetic) - sum(f.startswith('compiler') for f in failures)}"
        f"/{len(result.compiled)} ({len(untested)} untestable by synthesis)"
    )
    print(f"Hand-written cases:        {len(hand)}")
    print(f"Benign commands replayed:  {len(benign_events)} ({hunting_hits} hit low-level hunting rules)")
    print(f"Skipped Sigma rules:       {len(result.skipped)}")
    if failures:
        print("\nFAILURES")
        for f in failures:
            print("  " + f)
        return 1
    print("\nAll checks passed.")
    return 0


def write_layer(result: Build, proven: set[str]):
    scores: dict[str, int] = {}
    comments: dict[str, list[str]] = {}
    for sigma_id, rule in result.rules.items():
        for tag in rule.tags:
            if tag.namespace != "attack" or not tag.name.startswith("t"):
                continue
            tid = tag.name.upper()
            scores[tid] = max(scores.get(tid, 0), 2 if sigma_id in proven else 1)
            comments.setdefault(tid, []).append(rule.title)
    layer = {
        "name": f"detection-forge: {result.target.name}",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "2 = Sigma rule compiled to Wazuh and proven in the engine; 1 = compiled, not proven.",
        "gradient": {"colors": ["#ffe766", "#8ec843"], "minValue": 1, "maxValue": 2},
        "techniques": [
            {"techniqueID": tid, "score": score, "comment": "; ".join(sorted(set(comments[tid])))[:500]}
            for tid, score in sorted(scores.items())
        ],
    }
    out = ROOT / "dist" / f"{result.target.name}_navigator_layer.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(layer, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forge", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("fetch")
    for name in ("compile", "test"):
        p = sub.add_parser(name)
        p.add_argument("--target", default=str(ROOT / "targets" / "shadowpot.yaml"))
    args = parser.parse_args(argv)
    return {"fetch": fetch, "compile": compile_cmd, "test": test_cmd}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
