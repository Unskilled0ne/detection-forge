> **Moved.** This project now lives in [`defense-stack/detection-forge`](https://github.com/Unskilled0ne/defense-stack/tree/main/detection-forge) with its full history. This repository is archived.

# detection-forge

**Write detections once in [Sigma](https://sigmahq.io), compile them to Wazuh, and prove every compiled rule in a real Wazuh engine before it ships.**

There is no official Sigma backend for Wazuh, and Wazuh rules cannot express arbitrary boolean logic: a rule is a conjunction of field checks, and each field can be checked once. detection-forge contains a Sigma-to-Wazuh compiler that bridges the gap, and a test harness that holds it to account:

- **114 Sigma rules → 179 Wazuh rules**: 109 community rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) (pinned commit) and 5 custom honeypot rules.
- **166 of 179 compiled rule branches proven** in `wazuh/wazuh-manager:4.14.11` on every CI run. The other 13 use regex features the test synthesiser cannot reproduce, and are reported.
- **26 hand-written cases** (true positives and near misses) for the custom rules.
- **49 benign commands** that no medium-or-higher rule may fire on.
- **14 rules skipped, each with its reason** (they need fields the data does not have). Nothing is silently dropped.

The target data is the [ShadowPot](https://github.com/Unskilled0ne/shadowpot) honeypot: SigmaHQ's Linux `process_creation` rules run against the commands attackers type, answering *"which community detections would have fired if this session had happened on a real server?"*

## How the compiler works

```
Sigma YAML ──pySigma──▶ condition tree ──DNF──▶ OR of ANDs ──▶ one Wazuh rule per AND
                                                                │
                              literals on the same field ──▶ one PCRE2 pattern of lookaheads
```

1. **Parse** with pySigma 2.2. Field names and modifiers (`|contains`, `|startswith`, `|re`, `|all`, …) are resolved into typed values.
2. **Normalise to DNF.** `NOT` is pushed down to the literals with De Morgan's laws, and the tree becomes an OR of ANDs. An OR of values on one field (`Image|endswith: [a, b, c]`) stays a single literal with alternatives instead of multiplying rules. Contradictory branches (`x and not x`) are dropped, and the expansion is capped.
3. **One Wazuh rule per conjunct**, all sharing the title, level and ATT&CK IDs. Each carries `sigma:<uuid>#<branch>` so an alert identifies the exact branch of the Sigma condition that fired.
4. **One pattern per field.** A Wazuh rule checks a field once, so every literal on a field is folded into one anchored PCRE2 expression: positives become `(?=…)` and negations `(?!…)`. `condition: sel and not filter` therefore needs no extra rules. Sigma semantics are preserved: whole-value, case-insensitive matching with `*`/`?` wildcards, and unanchored `|re`.
5. **Stable IDs.** `ids/<target>.json` maps every `uuid#branch` to a Wazuh rule ID inside the target's range, so IDs never shift when rules are added or removed and alert history stays meaningful.

### Two findings the engine tests caught

- **Wazuh's XML parser does not decode entities.** An `&` written as `&amp;` inside a character class becomes the five characters `& a m p ;`, so the `m` in `findmnt` satisfied the word boundary after `find` and a *find* rule fired on `findmnt`. The compiler now emits `\x26`, `\x3c` and `\x3e` and refuses any pattern that still contains `<`, `>` or `&`. Python's `re` agreed with the buggy pattern; only the real engine showed the problem.
- **Stock rule 86600 swallows JSON events with a `timestamp`.** Wazuh's "Suricata messages" rule matches any JSON event with a `timestamp` field and is evaluated before custom rules, so real ShadowPot events never reached the Sigma rules. The homelab's own detection tests caught it; the synthesised events had no timestamp. The test template now mirrors real events and the base rules also hang off 86600.
- **`wazuh-logtest` writes results to stderr** when stdin is not a terminal, which matters for anyone scripting it.

### `Image` on command-line-only data

A honeypot records what the attacker typed, not which binary ran. The ShadowPot target maps `Image` onto the command line as a *command word*: `Image|endswith: /find` matches `find …`, `/usr/bin/find …` and `… | find`, but not `findmnt` or `cat /tmp/find.txt` (unit-tested). This is an approximation and the README says so. Rules that need `ParentImage`, `LogonId` and similar fields are skipped, not guessed.

## Proving the compiled rules

`forge test` starts a throwaway Wazuh manager with the compiled rules loaded, then replays:

| Input | Assertion |
| --- | --- |
| A **synthesised event for every branch**, built from the branch's literals and checked against the compiled pattern in Python first | Wazuh fires a rule whose compiled pattern matches the event, so the engine's decision agrees with the reference evaluation |
| **Hand-written cases** in `tests/events/` | `match` commands fire the named Sigma rule; `no_match` near misses do not |
| **Benign commands** in `tests/benign_commands.txt` | No medium-or-higher rule fires. Informational and low SigmaHQ rules are hunting rules that describe recon such as `uname -a`, so their hits are counted and reported instead |

It also writes `dist/shadowpot_navigator_layer.json` for [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Score 2 means proven in the engine, 1 means compiled only.

## Custom honeypot rules

| Rule | Level | ATT&CK |
| --- | --- | --- |
| Multi-architecture bot loader download chain (`cd /tmp; wget …; chmod 777 …`) | high | T1105, T1059.004 |
| Outlaw "mdrfckr" SSH key persistence (`chattr -ia .ssh; lockr -ia .ssh`) | critical | T1098.004, T1222.002 |
| Compromised account password changed (`echo "root:x" \| chpasswd`) | high | T1098, T1531 |
| Competing cryptominers killed (`pkill -9 xmrig; …`) | high | T1489, T1496 |
| Bot host fingerprinting one-liner (CPU + memory + arch probes chained) | medium | T1082, T1497.001 |

## Usage

```bash
pip install -e '.[dev]'
forge fetch      # SigmaHQ at the commit pinned in sources.yaml
forge compile    # dist/shadowpot_sigma_rules.xml + dist/shadowpot_report.json
forge test       # prove it in Wazuh (needs Docker)
```

Deploy `dist/shadowpot_sigma_rules.xml` into the manager's `etc/rules/` and ship ShadowPot's JSON log with a `log_format json` localfile. The homelab integration is in [Unskilled0ne/homelab](https://github.com/Unskilled0ne/homelab).

New log sources are added as targets (`targets/*.yaml`). A target defines field mappings, base rules, an ID range and an event template.

## Licensing

detection-forge is MIT. SigmaHQ rules are under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License); they are fetched at a pinned commit rather than vendored, and the generated rules keep each upstream rule's title and ID for attribution.
