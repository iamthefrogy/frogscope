#!/usr/bin/env python3
"""Turn a frogscope findings table into a short bounty shortlist.

Frogscope reports posture: 151 findings on 30 hosts in the shipped demo, most of
them protection and hygiene noise (`NO_WAF`, `HSTS_MISSING`, `VERSION_DISCLOSURE`).
A bounty report needs the small subset that can become a paid finding, one row
per condition rather than one row per rule, with the evidence that produced it.

This reads the SQLite store directly, keeps only the exposure families, collapses
overlapping rules that describe the same condition on the same host, and prints a
markdown shortlist with a manual verification prompt per condition.

Usage:
    python tools/triage.py --db data/frogscope.sqlite --project demo
    python tools/triage.py --db data/frogscope.sqlite --project demo --json
    python tools/triage.py --db data/frogscope.sqlite --project demo --all

Nothing here sends traffic or changes the store.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

import yaml

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONFIDENCE_RANK = {"confirmed": 3, "probable": 2, "possible": 1, "": 0}

# Clusters that map several rules onto one condition. Anything not listed keeps
# its rule id as the cluster, which is correct for the single-rule families.
CLUSTERS = {
    "takeover": (
        "DNS takeover candidate",
        "Cek target CNAME: apakah provider menyajikan halaman resource "
        "belum diklaim? Jangan klaim atau daftarkan apa pun.",
    ),
    "panel": (
        "Exposed management or admin panel",
        "Buka tanpa login. Apakah dashboard terbaca dan berisi data target? "
        "Jangan pernah submit kredensial.",
    ),
    "disclosure": (
        "Information disclosure",
        "Simpan response mentah dan pastikan isinya milik target, bukan "
        "halaman contoh.",
    ),
    "auth": (
        "Credentials over plaintext HTTP",
        "Pastikan form benar-benar mengirim kredensial lewat HTTP, bukan "
        "halaman statis.",
    ),
}

CLUSTER_OF_RULE = {
    "TAKEOVER_HIGH": "takeover",
    "TAKEOVER_MEDIUM": "takeover",
    "DANGLING_A_RECORD": "takeover",
    "ORIGIN_UNREACHABLE": "takeover",
    "MGMT_CONSOLE_NO_AUTH": "panel",
    "MGMT_CONSOLE_PUBLIC": "panel",
    "PANEL_CI_CD_EXPOSED": "panel",
    "PANEL_INFRA_CONSOLE_EXPOSED": "panel",
    "PANEL_NETWORK_DEVICE_EXPOSED": "panel",
    "PANEL_ADMIN_EXPOSED": "panel",
    "PANEL_STORAGE_EXPOSED": "panel",
    "PANEL_DEV_TOOL_EXPOSED": "panel",
    "PANEL_IOT_EXPOSED": "panel",
    "DISCLOSURE_CRITICAL": "disclosure",
    "DISCLOSURE_HIGH": "disclosure",
    "DISCLOSURE_MEDIUM": "disclosure",
    "STORAGE_BUCKET_EXPOSED": "disclosure",
    "AUTH_OVER_PLAINTEXT": "auth",
}

# Families kept by default. Everything else is posture, lifecycle, or context.
KEEP_FAMILIES = {"takeover", "mgmt", "panel_exposure", "disclosure", "remote_access"}
KEEP_RULES = {"AUTH_OVER_PLAINTEXT", "DIRECTORY_LISTING", "ERROR_DEBUG_PAGE",
              "DEFAULT_INSTALL_PAGE"}

# Suppressed unless --include-noise. These are real observations, just not
# reportable findings on their own.
NOISE_RULES = {"NO_WAF", "HSTS_MISSING", "VERSION_DISCLOSURE", "SHARED_INFRA",
               "API_SURFACE", "NONSTD_PORT_LIVE", "UNPROTECTED",
               "PLAINTEXT_NO_UPGRADE", "ORIGIN_REACHED_DIRECTLY", "EOL_SOFTWARE",
               "EOL_AGE", "OUTDATED_COMPONENT", "SUSPECTED_VULN_FAMILY",
               "CONCENTRATION_RISK", "THIRD_PARTY_SAAS", "SENSITIVE_HOSTNAME",
               "SERVER_INCONSISTENT", "PTR_MISMATCH", "DEFAULT_PAGE_SERVED",
               "SERVER_ERROR"}

VERIFY = {
    "takeover": "Cek CNAME dan halaman provider. Jangan klaim apa pun.",
    "panel": "Buka tanpa login, pastikan data target terbaca. Jangan submit kredensial.",
    "disclosure": "Simpan response mentah, pastikan isinya milik target.",
    "auth": "Pastikan form benar-benar memproses kredensial lewat HTTP.",
    "DIRECTORY_LISTING": "Cek isi direktori: file internal atau file contoh?",
    "ERROR_DEBUG_PAGE": "Cek stack trace: path, versi, atau kredensial internal?",
    "DEFAULT_INSTALL_PAGE": "Pastikan host ini memang milik target dan tidak dipakai.",
    "REMOTE_ACCESS_PORTAL": "Pastikan portal ini milik target dan terbuka tanpa VPN.",
}


def load_rules(config_dir: Path) -> dict[str, dict]:
    doc = yaml.safe_load((config_dir / "rules.yaml").read_text(encoding="utf-8"))
    return {r["id"]: r for r in doc.get("rules", [])}


def pick_project(conn: sqlite3.Connection, wanted: str | None) -> tuple[int, str]:
    rows = conn.execute("SELECT id, name, slug FROM projects ORDER BY id").fetchall()
    if not rows:
        sys.exit("no projects in this store")
    if wanted:
        needle = str(wanted).lower()
        for pid, name, slug in rows:
            if str(pid) == str(wanted) or needle in (str(name).lower(),
                                                     str(slug).lower()):
                return pid, name
        sys.exit(f"project {wanted!r} not found; have: "
                 + ", ".join(f"{n}/{s} ({i})" for i, n, s in rows))
    if len(rows) == 1:
        return rows[0][0], rows[0][1]
    sys.exit("several projects; pass --project with one of: "
             + ", ".join(f"{n}/{s} ({i})" for i, n, s in rows))


def latest_run(conn: sqlite3.Connection, project_id: int) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM runs WHERE project_id = ? AND duplicate_of IS NULL "
        "ORDER BY COALESCE(started_at,''), id DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    if not row:
        sys.exit("project has no runs")
    return row


def evidence_text(detail: dict | None) -> str:
    if not detail:
        return ""
    ev = detail.get("evidence") or {}
    keep = []
    for key in ("body_preview", "panel_product", "panel_group", "panel_exposure",
                "takeover_provider", "takeover_grade", "auth_required",
                "title", "status_code", "cname", "bucket", "directory"):
        if key in ev and ev[key] not in (None, "", [], {}):
            value = ev[key]
            if isinstance(value, (list, dict)):
                value = json.dumps(value)[:80]
            keep.append(f"{key}={value}")
        if len(keep) == 4:
            break
    return ", ".join(str(k)[:90] for k in keep)


def build(conn: sqlite3.Connection, project_id: int, run: sqlite3.Row,
          rules: dict[str, dict], *, include_noise: bool, include_certs: bool,
          keep_all: bool) -> tuple[list[dict], dict[str, int]]:
    endpoints = {
        r["endpoint_key"]: dict(r)
        for r in conn.execute("SELECT * FROM endpoints WHERE run_id = ?", (run["id"],))
    }
    rows = conn.execute(
        "SELECT rule_id, severity, confidence, asset_key, title, detail_json "
        "FROM findings WHERE run_id = ? AND status = 'open'",
        (run["id"],),
    ).fetchall()

    kept: dict[tuple[str, str], dict] = {}
    dropped: dict[str, int] = {}
    for rule_id, severity, confidence, asset_key, title, detail_json in rows:
        rule = rules.get(rule_id, {})
        family = rule.get("family", "")
        wanted = (keep_all
                  or family in KEEP_FAMILIES
                  or rule_id in KEEP_RULES
                  or (include_certs and family == "certificate")
                  or (include_noise and rule_id in NOISE_RULES))
        if not wanted:
            dropped[rule_id] = dropped.get(rule_id, 0) + 1
            continue

        endpoint = None
        detail = json.loads(detail_json) if detail_json else {}
        detail_eps = [e for e in (detail.get("endpoints") or []) if e] or [asset_key]
        primary = endpoints.get(detail_eps[0], {})
        if not primary:
            primary = next((endpoints[e] for e in detail_eps if e in endpoints), {})
        host = primary.get("host") or asset_key
        cluster_key = CLUSTER_OF_RULE.get(rule_id, rule_id)
        key = (host, cluster_key)
        endpoint = primary
        item = kept.setdefault(key, {
            "host": host,
            "asset_key": asset_key,
            "cluster": cluster_key,
            "severity": severity,
            "confidence": confidence,
            "points": int(rule.get("points") or 0),
            "rules": [],
            "titles": [],
            "endpoints": [],
            "evidence": evidence_text(detail),
            "panel_product": next(
                (endpoints[e].get("panel_product") for e in detail_eps
                 if endpoints.get(e, {}).get("panel_product")), ""
            ) or endpoint.get("panel_product") or "",
            "panel_group": endpoint.get("panel_group") or "",
            "status_code": endpoint.get("status_code"),
        })
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(item["severity"], 0):
            item["severity"] = severity
        if CONFIDENCE_RANK.get(confidence, 0) > CONFIDENCE_RANK.get(item["confidence"], 0):
            item["confidence"] = confidence
        item["points"] = max(item["points"], int(rule.get("points") or 0))
        if rule_id not in item["rules"]:
            item["rules"].append(rule_id)
        if title not in item["titles"]:
            item["titles"].append(title)
        for ep in detail_eps:
            if ep not in item["endpoints"]:
                item["endpoints"].append(ep)
        if not item["evidence"]:
            item["evidence"] = evidence_text(detail)

    clusters = list(kept.values())
    # DISCLOSURE_MEDIUM is literally "directory listing or error output", so on a
    # host that already has the specific rule it adds a second row for one
    # condition. Drop it there and keep it everywhere else.
    specific = {c["host"] for c in clusters
                if c["cluster"] in ("DIRECTORY_LISTING", "ERROR_DEBUG_PAGE")}
    clusters = [c for c in clusters
                if not (c["cluster"] == "disclosure"
                        and set(c["rules"]) == {"DISCLOSURE_MEDIUM"}
                        and c["host"] in specific)]
    for item in clusters:
        cluster = item["cluster"]
        if cluster in CLUSTERS:
            label, hint = CLUSTERS[cluster]
        else:
            label, hint = item["titles"][0], VERIFY.get(cluster, "")
        product = item["panel_product"]
        if product and product.lower() not in label.lower():
            label = f"{label} ({product})"
        item["label"] = label
        item["hint"] = hint
        item["rules"].sort()
        item["endpoints"].sort()

    clusters.sort(key=lambda c: (-SEVERITY_RANK.get(c["severity"], 0), -c["points"],
                                 c["host"], c["label"]))
    return clusters, dropped


def render_markdown(clusters: list[dict], dropped: dict[str, int], meta: dict) -> str:
    out = [f"# Shortlist triage: {meta['project']}", ""]
    out.append(f"Run `{meta['run_key']}`, {meta['row_count']} baris input, "
               f"{meta['finding_total']} temuan mentah.")
    out.append(f"Setelah filter: **{len(clusters)} kondisi** di "
               f"{len({c['host'] for c in clusters})} host.")
    out.append("")
    if not clusters:
        out.append("Tidak ada yang lolos filter. Kalau ini tidak masuk akal, "
                   "jalankan dengan `--all` untuk melihat semuanya.")
        return "\n".join(out)

    out.append("| # | Host | Kondisi | Severity | Rules |")
    out.append("|---|---|---|---|---|")
    for i, c in enumerate(clusters, 1):
        out.append(f"| {i} | `{c['host']}` | {c['label']} | {c['severity']} "
                   f"| {', '.join(c['rules'])} |")
    out.append("")
    for i, c in enumerate(clusters, 1):
        out.append(f"## {i}. {c['host']}: {c['label']}")
        out.append("")
        out.append(f"- Severity: **{c['severity']}**, confidence: {c['confidence']}, "
                   f"poin: {c['points']}")
        out.append(f"- Rules: {', '.join(c['rules'])}")
        out.append(f"- Endpoint: {', '.join(f'`{e}`' for e in c['endpoints'])}"
                   + (f" (status {c['status_code']})" if c["status_code"] else ""))
        if c["evidence"]:
            out.append(f"- Bukti: {c['evidence']}")
        if c["panel_group"]:
            out.append(f"- Panel group: {c['panel_group']}")
        out.append(f"- Verifikasi: {c['hint']}")
        out.append("")
    if dropped:
        top = sorted(dropped.items(), key=lambda kv: -kv[1])[:6]
        out.append("Disembunyikan (noise atau di luar paid impact): "
                   + ", ".join(f"{rule} x{count}" for rule, count in top))
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/frogscope.sqlite")
    ap.add_argument("--config", default="config")
    ap.add_argument("--project")
    ap.add_argument("--run", help="run id or key; default: latest")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--top", type=int, default=0, help="limit output rows")
    ap.add_argument("--all", action="store_true", help="keep every rule")
    ap.add_argument("--include-noise", action="store_true")
    ap.add_argument("--include-certs", action="store_true")
    args = ap.parse_args()

    db = Path(args.db)
    if not db.exists():
        sys.exit(f"no database at {db}")
    rules = load_rules(Path(args.config))
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        project_id, project_name = pick_project(conn, args.project)
        if args.run:
            run = conn.execute(
                "SELECT * FROM runs WHERE project_id = ? AND (id = ? OR run_key = ?)",
                (project_id, args.run, args.run),
            ).fetchone()
            if not run:
                sys.exit(f"run {args.run!r} not found")
        else:
            run = latest_run(conn, project_id)
        clusters, dropped = build(conn, project_id, run, rules,
                                  include_noise=args.include_noise,
                                  include_certs=args.include_certs,
                                  keep_all=args.all)
        total = conn.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?",
                             (run["id"],)).fetchone()[0]
        if args.top:
            clusters = clusters[: args.top]
        meta = {"project": project_name, "run_key": run["run_key"],
                "row_count": run["row_count"], "finding_total": total}
        if args.json:
            print(json.dumps({"meta": meta, "conditions": clusters,
                              "suppressed": dropped}, indent=1))
        else:
            print(render_markdown(clusters, dropped, meta))
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
