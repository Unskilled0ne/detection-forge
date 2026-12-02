"""Sigma values to PCRE2, with Sigma's matching semantics.

Sigma strings match the whole field value, case-insensitively, with `*` and `?`
wildcards. `|re` values are searched, not anchored. Several literals on one field
are combined into one pattern of lookaheads, because a Wazuh rule checks each field
once: positive literals become (?=...), negated ones (?!...).
"""

from __future__ import annotations

import re

from sigma.types import (
    SigmaCIDRExpression,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from forge.dnf import Literal, Unsupported

# Characters that separate commands and arguments in a shell command line.
# Written with hex escapes: Wazuh's XML parser does not decode entities, so a pattern
# must never contain < > & (an escaped "&amp;" would become five literal characters).
SHELL_BOUNDARY = r"(?:^|[\s;\x26|()`]|\$\()"
SHELL_END = r"(?=[\s;\x26|()`]|$)"
XML_UNSAFE = {"<": r"\x3c", ">": r"\x3e", "&": r"\x26", '"': r"\x22", "'": r"\x27"}


def escape(text: str) -> str:
    """Escape a literal for PCRE2 without any XML-special characters."""
    out = []
    for c in text:
        if c in XML_UNSAFE:
            out.append(XML_UNSAFE[c])
        elif c.isalnum() or c in " _":
            out.append(c)
        else:
            out.append("\\" + c)
    return "".join(out)


def xml_safe_regex(pattern: str) -> str:
    """Rewrite a user regex so it contains no XML-special characters."""
    if "(?<" in pattern or "(?P<" in pattern or "(?P>" in pattern:
        raise Unsupported("regex uses lookbehind or named groups (they need < or >)")
    return "".join(XML_UNSAFE.get(c, c) for c in pattern)


def sigma_string(value: SigmaString) -> str:
    parts = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            parts.append(escape(part))
    return "".join(parts)


def regex_flags(value: SigmaRegularExpression) -> str:
    mapping = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        SigmaRegularExpressionFlag.DOTALL: "s",
    }
    return "".join(mapping[f] for f in value.flags if f in mapping)


def literal_body(literal: Literal) -> str:
    """A pattern that, applied at position 0, matches when the literal holds (ignoring negation)."""
    if isinstance(literal.value, tuple):
        return "(?:" + "|".join(literal_body(Literal(literal.field, v)) for v in literal.value) + ")"
    value = literal.value
    if isinstance(value, SigmaRegularExpression):
        flags = regex_flags(value)
        inner = xml_safe_regex(value.regexp if isinstance(value.regexp, str) else value.regexp.original)
        return f"(?{flags}:.*?(?:{inner}))" if flags else f".*?(?:{inner})"
    if isinstance(value, SigmaString):
        if value.contains_placeholder():
            raise Unsupported("placeholders are not expanded")
        return f"(?i:{sigma_string(value)})$"
    if isinstance(value, SigmaNumber):
        return f"{escape(str(value))}$"
    if isinstance(value, SigmaExists):
        return ".+" if value.exists else "$"
    if isinstance(value, SigmaNull):
        return "$"
    if isinstance(value, SigmaCIDRExpression):
        alternatives = "|".join(sigma_string(SigmaString(p)) for p in value.expand(wildcard="*"))
        return f"(?:{alternatives})$"
    raise Unsupported(f"value type {type(value).__name__}")


def image_literal_body(literal: Literal) -> str:
    """Approximate `Image` on data that only has a command line.

    `Image|endswith: /wget` becomes "a command word that is wget, optionally with a path",
    searched anywhere in the command line so pipelines (`curl ... | sh`) are covered.
    """
    if isinstance(literal.value, tuple):
        return "(?:" + "|".join(image_literal_body(Literal(literal.field, v)) for v in literal.value) + ")"
    value = literal.value
    if not isinstance(value, SigmaString):
        raise Unsupported("Image with a non-string value")
    text = sigma_string(value)
    # Leading wildcard + "/name" is the common SigmaHQ form; keep any trailing wildcard.
    text = re.sub(r"^\.\*\\/", "", text)
    text = re.sub(r"^\\/", "", text)
    return f"(?i:.*?{SHELL_BOUNDARY}(?:\\S*/)?{text}{SHELL_END})"


def field_pattern(items: list[tuple[Literal, bool]]) -> str:
    """Combine every literal on one field into one anchored PCRE2 pattern.

    items: (literal, is_image) pairs; Image literals are approximated on the command line.
    """
    pieces = []
    for literal, is_image in items:
        body = image_literal_body(literal) if is_image else literal_body(literal)
        pieces.append(f"(?!{body})" if literal.negated else f"(?={body})")
    return "(?s)^" + "".join(pieces)
