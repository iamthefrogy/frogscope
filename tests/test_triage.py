"""Tests for tools/triage.py, the bounty shortlist built on the store.

The tool is not part of the package, so it is loaded by path. Each test builds
its own SQLite store: the point is the collapsing and filtering logic, not the
repository's real demo data.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

TOOL = Path(__file__).resolve().parents[1] / "tools" / "triage.py"


def load_triage():
    spec = importlib.util.spec_from_file_location("frogscope_triage", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


triage = load_triage()


@pytest.fixture()
def store(tmp_path: Path) -> Path:
    """A store shaped like frogscope's, with three hosts and nine findings."""
    db = tmp_path / "store.sqlite"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE projects (id INTEGER PRIMARY KEY, slug TEXT, name TEXT);
        CREATE TABLE runs (
            id INTEGER PRIMARY KEY, project_id INTEGER, run_key TEXT,
            row_count INTEGER, started_at TEXT, duplicate_of INTEGER
        );
        CREATE TABLE endpoints (
            run_id INTEGER, endpoint_key TEXT, host TEXT, panel_product TEXT,
            panel_group TEXT, status_code INTEGER
        );
        CREATE TABLE findings (
            run_id INTEGER, rule_id TEXT, severity TEXT, confidence TEXT,
            asset_key TEXT, title TEXT, detail_json TEXT, status TEXT
        );
        """
    )
    conn.execute("INSERT INTO projects VALUES (1, 'demo', 'Demo')")
    conn.execute(
        "INSERT INTO runs VALUES (1, 1, 'run-test', 3, "
        "'2026-01-01T00:00:00+00:00', NULL)"
    )
    conn.executemany(
        "INSERT INTO endpoints VALUES (?,?,?,?,?,?)",
        [
            (1, "h1.example.com:8443", "h1.example.com", "Jenkins", "ci_cd", 200),
            (1, "h2.example.com:443", "h2.example.com", "", "", 200),
            (1, "h3.example.com:443", "h3.example.com", "", "", 200),
        ],
    )

    def finding(rule, sev, conf, asset, detail, title="t"):
        conn.execute(
            "INSERT INTO findings VALUES (1,?,?,?,?,?,?,'open')",
            (rule, sev, conf, asset, title, json.dumps(detail)),
        )

    finding("PANEL_CI_CD_EXPOSED", "critical", "probable", "h1.example.com",
            {"endpoints": ["h1.example.com:8443"],
             "evidence": {"panel_product": "Jenkins",
                          "body_preview": "Welcome to Jenkins!"}})
    finding("MGMT_CONSOLE_NO_AUTH", "critical", "probable", "h1.example.com",
            {"endpoints": ["h1.example.com:8443"],
             "evidence": {"auth_required": False}})
    finding("MGMT_CONSOLE_PUBLIC", "high", "confirmed", "h1.example.com",
            {"endpoints": ["h1.example.com:8443"],
             "evidence": {"mgmt_surface": True}})
    finding("DIRECTORY_LISTING", "high", "confirmed", "h2.example.com",
            {"endpoints": ["h2.example.com:443"],
             "evidence": {"directory": "/files/"}})
    finding("DISCLOSURE_MEDIUM", "medium", "confirmed", "h2.example.com",
            {"endpoints": ["h2.example.com:443"], "evidence": {}})
    finding("NO_WAF", "medium", "confirmed", "h2.example.com",
            {"endpoints": ["h2.example.com:443"], "evidence": {}})
    finding("HSTS_MISSING", "low", "confirmed", "h2.example.com",
            {"endpoints": ["h2.example.com:443"], "evidence": {}})
    finding("TAKEOVER_HIGH", "critical", "probable", "h3.example.com",
            {"endpoints": ["h3.example.com:443"],
             "evidence": {"takeover_grade": "high"}})
    finding("EOL_SOFTWARE", "critical", "probable", "h3.example.com",
            {"endpoints": ["h3.example.com:443"], "evidence": {}})
    conn.commit()
    conn.close()
    return db


@pytest.fixture()
def rules_doc() -> dict:
    def rule(rid, family, points, severity):
        return {"id": rid, "family": family, "points": points, "severity": severity}

    return {"rules": [
        rule("PANEL_CI_CD_EXPOSED", "panel_exposure", 40, "critical"),
        rule("MGMT_CONSOLE_NO_AUTH", "mgmt", 34, "critical"),
        rule("MGMT_CONSOLE_PUBLIC", "mgmt", 16, "high"),
        rule("DIRECTORY_LISTING", "hygiene", 18, "high"),
        rule("DISCLOSURE_MEDIUM", "disclosure", 12, "medium"),
        rule("NO_WAF", "protection", 8, "medium"),
        rule("HSTS_MISSING", "encryption", 6, "low"),
        rule("TAKEOVER_HIGH", "takeover", 40, "critical"),
        rule("EOL_SOFTWARE", "lifecycle", 0, "critical"),
    ]}


def run_build(db: Path, rules_doc: dict, **kwargs):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    run = conn.execute("SELECT * FROM runs WHERE id = 1").fetchone()
    rules = {r["id"]: r for r in rules_doc["rules"]}
    defaults = {"include_noise": False, "include_certs": False, "keep_all": False}
    defaults.update(kwargs)
    clusters, dropped = triage.build(conn, 1, run, rules, **defaults)
    conn.close()
    return clusters, dropped


def test_panel_rules_collapse_to_one_condition(store, rules_doc):
    clusters, _ = run_build(store, rules_doc)
    panels = [c for c in clusters if c["host"] == "h1.example.com"]
    assert len(panels) == 1
    panel = panels[0]
    assert panel["rules"] == ["MGMT_CONSOLE_NO_AUTH", "MGMT_CONSOLE_PUBLIC",
                              "PANEL_CI_CD_EXPOSED"]
    assert panel["severity"] == "critical"
    # confirmed outranks probable when the same condition carries several rules.
    assert panel["confidence"] == "confirmed"
    assert panel["panel_product"] == "Jenkins"
    assert panel["label"].endswith("(Jenkins)")


def test_endpoint_and_product_come_from_detail(store, rules_doc):
    """The finding is host-level; the port comes from detail.endpoints."""
    clusters, _ = run_build(store, rules_doc)
    panel = next(c for c in clusters if c["host"] == "h1.example.com")
    assert panel["endpoints"] == ["h1.example.com:8443"]
    assert panel["status_code"] == 200


def test_noise_is_dropped_and_counted(store, rules_doc):
    clusters, dropped = run_build(store, rules_doc)
    kept = {rule for c in clusters for rule in c["rules"]}
    assert "NO_WAF" not in kept
    assert "HSTS_MISSING" not in kept
    assert "EOL_SOFTWARE" not in kept
    assert dropped["NO_WAF"] == 1
    assert dropped["HSTS_MISSING"] == 1
    assert dropped["EOL_SOFTWARE"] == 1


def test_redundant_disclosure_is_suppressed(store, rules_doc):
    """DISCLOSURE_MEDIUM duplicates a directory listing on the same host."""
    clusters, _ = run_build(store, rules_doc)
    h2 = [c for c in clusters if c["host"] == "h2.example.com"]
    assert [c["cluster"] for c in h2] == ["DIRECTORY_LISTING"]


def test_keep_all_keeps_noise(store, rules_doc):
    clusters, dropped = run_build(store, rules_doc, keep_all=True)
    kept = {rule for c in clusters for rule in c["rules"]}
    assert "NO_WAF" in kept
    assert "EOL_SOFTWARE" in kept
    assert dropped == {}


def test_takeover_cluster_keeps_grade(store, rules_doc):
    clusters, _ = run_build(store, rules_doc)
    takeover = next(c for c in clusters if c["cluster"] == "takeover")
    assert takeover["severity"] == "critical"
    assert "takeover_grade=high" in takeover["evidence"]


def test_project_lookup_accepts_name_or_slug(store):
    conn = sqlite3.connect(store)
    assert triage.pick_project(conn, "Demo") == (1, "Demo")
    assert triage.pick_project(conn, "demo") == (1, "Demo")
    assert triage.pick_project(conn, None) == (1, "Demo")
    conn.close()


def test_cli_json_roundtrip(store, rules_doc, tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "rules.yaml").write_text(yaml.safe_dump(rules_doc), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(TOOL), "--db", str(store), "--config", str(config),
         "--project", "demo", "--json"],
        capture_output=True, text=True, check=True,
    )
    payload = json.loads(result.stdout)
    assert payload["meta"]["project"] == "Demo"
    assert [c["host"] for c in payload["conditions"]] == [
        "h1.example.com", "h3.example.com", "h2.example.com",
    ]
    assert payload["suppressed"]["NO_WAF"] == 1
