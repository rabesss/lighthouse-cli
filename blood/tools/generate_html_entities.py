#!/usr/bin/env python3
"""Regenerate blood/lh/html_entities.blood from Python 3.12 html.entities.html5."""
from __future__ import annotations

import html.entities
import sys
from pathlib import Path

EXPECTED_PYTHON = (3, 12)
OUTPUT = Path(__file__).resolve().parents[1] / "lh" / "html_entities.blood"

HEADER_LINES = [
    "// Generated from Python 3.12 html.entities.html5 semicolon-terminated names.",
    "// Python's Lib/html/entities.py states the data comes from the WHATWG HTML",
    "// named character reference tables; see blood/THIRD_PARTY_NOTICES.md for the",
    "// full attribution, copyright notice and PSF License Version 2 text.",
    "// Copyright (c) 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010,",
    "// 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023",
    "// Python Software Foundation; All Rights Reserved.",
    "// Changes: mapping entries are grouped by first character and rewritten as",
    "// static Blood lookup tables; no Python code is executed at runtime.",
    "// Reproduce from the repository root with:",
    "//   python3 blood/tools/generate_html_entities.py",
    "// Each table starts and ends with '~' and stores name=codepoint[,codepoint] records.",
]


def _const_name(letter: str) -> str:
    return f"ENTITY_TABLE_{'UPPER' if letter.isupper() else 'LOWER'}_{letter.upper()}"


def _encode_value(value: str) -> str:
    return ",".join(str(ord(ch)) for ch in value)


def render() -> str:
    if sys.version_info[:2] != EXPECTED_PYTHON:
        raise SystemExit(
            f"requires Python {EXPECTED_PYTHON[0]}.{EXPECTED_PYTHON[1]}, "
            f"got {sys.version.split()[0]}"
        )
    items: dict[str, str] = {}
    for key, value in html.entities.html5.items():
        if key.endswith(";"):
            name = key[:-1]
            assert name and name.isascii() and name.isalnum(), repr(name)
            assert name not in items, repr(name)
            assert value and len(value) <= 2, repr(value)
            items[name] = value
    assert len(items) == 2125, len(items)
    groups: dict[str, list[tuple[str, str]]] = {}
    for name in sorted(items):
        first = name[0]
        assert first.isascii() and first.isalpha(), repr(first)
        groups.setdefault(first, []).append((name, items[name]))
    assert len(groups) == 52, len(groups)

    lines = ["namespace lh.html_entities", ""]
    lines.extend(HEADER_LINES)
    for letter in sorted(groups):
        records = "~".join(
            f"{name}={_encode_value(value)}" for name, value in groups[letter]
        )
        line = f'const {_const_name(letter)}: str = "~{records}~"'
        assert len(line) < 8192, len(line)
        lines.append(line)
    lines.extend(
        [
            "",
            'priv fn table_value(raw: str) -> Option<str> {',
            '    if raw.contains(",") {',
            '        let parts = raw.split_once(",") ?? return .None',
            "        let first = std.num.parse_u64(parts.before) ?? return .None",
            "        let second = std.num.parse_u64(parts.after) ?? return .None",
            "        if first > 1114111 || second > 1114111 {",
            "            return .None",
            "        }",
            "        let out = std.text.from_scalar(first.to_u32())",
            "        std.text.push_scalar(mut out, second.to_u32())",
            "        return .Some(out)",
            "    }",
            "    let codepoint = std.num.parse_u64(raw) ?? return .None",
            "    if codepoint > 1114111 {",
            "        return .None",
            "    }",
            "    .Some(std.text.from_scalar(codepoint.to_u32()))",
            "}",
            "",
            "priv fn lookup(table: str, name: str) -> Option<str> {",
            '    let needle = "~${name}="',
            "    let at = std.text.find(table.clone(), needle.clone()) ?? return .None",
            "    let value_start = at + needle.len()",
            '    let value_end = std.text.find_from(table.clone(), "~", value_start) ?? table.len()',
            "    table_value(table[value_start..value_end].clone())",
            "}",
            "",
            "pub fn named_entity(name: str) -> Option<str> {",
            "    if name.is_empty() {",
            "        return .None",
            "    }",
            "    let first = name.byte(0)",
        ]
    )
    for letter in sorted(groups):
        table = _const_name(letter)
        lines.append(f"    if first == '{letter}' {{ return lookup({table}.clone(), name) }}")
    lines.extend(["    .None", "}", ""])
    return "\n".join(lines)


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--check"]):
        raise SystemExit("usage: python3 blood/tools/generate_html_entities.py [--check]")
    rendered = render()
    if args == ["--check"]:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            raise SystemExit(f"{OUTPUT} is out of date; run without --check")
        print(f"OK: {OUTPUT} matches Python html.entities.html5")
        return
    OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUTPUT} ({len(rendered.encode('utf-8'))} bytes)")


if __name__ == "__main__":
    main()
