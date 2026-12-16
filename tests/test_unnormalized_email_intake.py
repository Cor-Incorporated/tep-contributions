"""Public intake must reject addresses hidden by percent-encoding or compatibility characters.

These tests drive scripts/validate.py the way CI does: a payload file plus a
matching meta sidecar. They fail while an address can survive that run and
still be recovered from the submitted file by percent-decoding and Unicode
compatibility normalization.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from urllib.parse import unquote, unquote_plus


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate.py"
NAMED_FIXTURE = (
    ROOT / "tests" / "fixtures" / "grift-cli-v060-contract" / "named-public.json"
)

ADDRESS = "contributor@example.com"
LOCAL, DOMAIN = ADDRESS.split("@", 1)
FULLWIDTH_AT = "\uff20"
SMALL_AT = "\ufe6b"
PURPOSE = "TEP Report 集計と参照分布 vNext"


def _expanded_forms(value: str) -> set[str]:
    """Forms a reader can obtain by decoding and compatibility-normalizing."""

    seen: set[str] = set()
    pending = [value]
    while pending and len(seen) < 48:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        for nxt in (
            unicodedata.normalize("NFKC", current),
            unquote(current),
            unquote_plus(current),
        ):
            if nxt not in seen:
                pending.append(nxt)
    return seen


def _walk_strings(node: object):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _walk_strings(key)
            yield from _walk_strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_strings(item)


def recovered_addresses(raw: str) -> set[str]:
    """Addresses a corpus reader can recover from a submitted payload file."""

    found: set[str] = set()
    for text in _walk_strings(json.loads(raw)):
        for form in _expanded_forms(text):
            if ADDRESS in form:
                found.add(ADDRESS)
    return found


def reveals_at_sign(raw: str) -> bool:
    for text in _walk_strings(json.loads(raw)):
        if any("@" in form for form in _expanded_forms(text)):
            return True
    return False


def _legacy(metrics: object, **extra: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "contribution_schema": "tep-contribution-v1",
        "purpose": PURPOSE,
        "provenance": {
            "tool_name": "grift",
            "tool_version": "0.5.5",
            "definition_version": "x",
            "origin_definition_version": "x",
            "activity_definition_version": "x",
            "analysis_scope": "repo",
        },
        "metrics": metrics,
        "context_profile": {},
    }
    payload.update(extra)
    return payload


def _named(project_id: str) -> dict[str, object]:
    payload = json.loads(NAMED_FIXTURE.read_text(encoding="utf-8"))
    payload["data"]["project"]["project_id"] = project_id
    payload["data"]["authority"]["accounts"][0]["project_id"] = project_id
    return payload


def _dumps(payload: dict[str, object]) -> str:
    return json.dumps(payload, ensure_ascii=False)


def _hide(kind: str) -> str:
    """Store ADDRESS so a literal at-sign search does not see it."""

    hidden = {
        "percent": f"{LOCAL}%40{DOMAIN}",
        "percent-twice": f"{LOCAL}%2540{DOMAIN}",
        "percent-thrice": f"{LOCAL}%252540{DOMAIN}",
        "fullwidth": f"{LOCAL}{FULLWIDTH_AT}{DOMAIN}",
        "small": f"{LOCAL}{SMALL_AT}{DOMAIN}",
        "percent-fullwidth": f"{LOCAL}%EF%BC%A0{DOMAIN}",
        "percent-twice-fullwidth": f"{LOCAL}%25EF%25BC%25A0{DOMAIN}",
    }
    return hidden[kind]


HIDING = (
    "percent",
    "percent-twice",
    "percent-thrice",
    "fullwidth",
    "small",
    "percent-fullwidth",
    "percent-twice-fullwidth",
)


def obfuscated_payloads() -> list[tuple[str, str]]:
    cases: list[tuple[str, str]] = []
    for kind in HIDING:
        hidden = _hide(kind)
        cases.append(
            (
                f"v1-metric-{kind}",
                _dumps(_legacy({"series": {"label": f"contact {hidden} retained"}})),
            )
        )
        cases.append(
            (
                f"v1-metric-list-{kind}",
                _dumps(_legacy({"series": [hidden]})),
            )
        )
        cases.append(
            (
                f"v1-attribution-{kind}",
                _dumps(_legacy({"series": {"label": "plain"}}, attribution=hidden)),
            )
        )
        cases.append(
            (
                f"v1-provenance-{kind}",
                _dumps(
                    _legacy(
                        {"series": {"label": "plain"}},
                        provenance={
                            "tool_name": hidden,
                            "tool_version": "0.5.5",
                            "definition_version": "x",
                            "origin_definition_version": "x",
                            "activity_definition_version": "x",
                            "analysis_scope": "repo",
                        },
                    )
                ),
            )
        )
        cases.append(
            (
                f"v1-context-{kind}",
                _dumps(
                    _legacy(
                        {"series": {"label": "plain"}},
                        context_profile={"note": hidden},
                    )
                ),
            )
        )
        cases.append((f"v2-project-id-{kind}", _dumps(_named(hidden))))
        cases.append(
            (f"v2-project-id-gid-{kind}", _dumps(_named(f"gid://{hidden}/project")))
        )

    escaped = _dumps(
        _legacy({"series": {"label": f"{LOCAL}{FULLWIDTH_AT}{DOMAIN}"}})
    ).replace(FULLWIDTH_AT, "\\uFF20")
    cases.append(("v1-metric-json-escape-fullwidth", escaped))
    escaped_named = _dumps(_named(f"{LOCAL}{FULLWIDTH_AT}{DOMAIN}")).replace(
        FULLWIDTH_AT, "\\uFF20"
    )
    cases.append(("v2-project-id-json-escape-fullwidth", escaped_named))
    escaped_small = _dumps(
        _legacy({"series": {"label": f"{LOCAL}{SMALL_AT}{DOMAIN}"}})
    ).replace(SMALL_AT, "\\uFE6B")
    cases.append(("v1-metric-json-escape-small", escaped_small))
    return cases


class EmailNormalizationIntakeTests(unittest.TestCase):
    def run_intake(
        self, payload_raw: str
    ) -> tuple[subprocess.CompletedProcess[str], bytes, bytes | None]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload_dir = root / "payloads" / "2026"
            payload_dir.mkdir(parents=True)
            payload_path = payload_dir / "security-case.json"
            payload_path.write_text(payload_raw, encoding="utf-8")
            before = payload_path.read_bytes()
            digest = hashlib.sha256(before).hexdigest()
            meta = {
                "id": "security-case",
                "sha256": digest,
                "received_at": "2026-08-31T00:00:00Z",
                "door": "pr",
            }
            (payload_dir / "security-case.meta.json").write_text(
                json.dumps(meta), encoding="utf-8"
            )
            result = subprocess.run(
                [sys.executable, str(VALIDATOR)],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            after = payload_path.read_bytes() if payload_path.is_file() else None
            return result, before, after

    def assert_rejected_unchanged(self, payload_raw: str) -> None:
        result, before, after = self.run_intake(payload_raw)
        self.assertEqual(after, before)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_obfuscated_addresses_in_published_fields_are_rejected(self) -> None:
        cases = obfuscated_payloads()
        self.assertGreaterEqual(len(cases), 40)
        for name, raw in cases:
            with self.subTest(name=name):
                self.assertIn(ADDRESS, recovered_addresses(raw))
                self.assert_rejected_unchanged(raw)

    def test_obfuscated_at_sign_without_a_domain_is_rejected(self) -> None:
        stored = (
            "ref%40internal",
            "ref%2540internal",
            f"ref{FULLWIDTH_AT}internal",
            f"ref{SMALL_AT}internal",
            "ref%EF%BC%A0internal",
        )
        cases = []
        for value in stored:
            cases.append(
                ("v1-metric", value, _dumps(_legacy({"series": {"label": value}})))
            )
            cases.append(
                (
                    "v1-attribution",
                    value,
                    _dumps(
                        _legacy({"series": {"label": "plain"}}, attribution=value)
                    ),
                )
            )
            cases.append(("v2-project-id", value, _dumps(_named(value))))
        for where, value, raw in cases:
            with self.subTest(where=where, value=value):
                self.assertTrue(reveals_at_sign(raw))
                self.assertNotIn(ADDRESS, recovered_addresses(raw))
                self.assert_rejected_unchanged(raw)

    def test_literal_and_json_escaped_commercial_at_remain_rejected(self) -> None:
        literal_metric = _dumps(_legacy({"series": {"label": ADDRESS}}))
        literal_named = _dumps(_named(ADDRESS))
        escaped = _dumps(_legacy({"series": {"label": ADDRESS}})).replace("@", "\\u0040")
        for name, raw in (
            ("v1-metric-literal", literal_metric),
            ("v2-project-id-literal", literal_named),
            ("v1-metric-json-escape-commercial-at", escaped),
        ):
            with self.subTest(name=name):
                self.assertIn(ADDRESS, recovered_addresses(raw))
                self.assert_rejected_unchanged(raw)

    def test_benign_percent_encoding_and_compatibility_text_still_passes(self) -> None:
        payloads = (
            _dumps(_legacy({"series": {"label": "ratio 100%25 complete"}})),
            _dumps(_legacy({"series": {"label": "width \uff21"}})),
            _dumps(_named("100%25")),
            _dumps(_named("project-123")),
        )
        for raw in payloads:
            with self.subTest(raw=raw):
                self.assertFalse(reveals_at_sign(raw))
                result, before, after = self.run_intake(raw)
                self.assertEqual(after, before)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
