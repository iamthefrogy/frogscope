# Maintenance

This is the maintainer document. `README.md` covers install and use; this file
covers the things you only need when you are changing the tool itself: refreshing
the detection catalogue, keeping the rule and fingerprint data honest, and the
checks that must pass before a release.

Nothing here is a runtime dependency. **Nothing depends on nuclei at runtime**:
no template is downloaded, bundled, imported, or executed. Upstream projects are
read by a human during a review, and whatever survives that review is rewritten
as our own predicate logic over fields a scan already returned. The catalogue is
a checklist and a source of inspiration, never an input.

## What lives where

| Path | Contents | Who edits |
|---|---|---|
| `config/rules.yaml` | 60 scoring rules, 6 modifiers, 1 exclusion | detection changes |
| `config/fingerprints.yaml` | 83 panels, 10 default pages, 6 disclosure, 4 storage | panel and page detection |
| `config/takeover.yaml` | 85 providers, CNAME suffixes, body and title fingerprints, grades | takeover coverage |
| `config/classify.yaml` | title classes, environment keywords, auth surfaces | classification |
| `config/ports.yaml` | port groups and port categories | network labels |
| `config/catalogue.yaml` | provenance: what was reviewed, when, what was adopted and excluded | every catalogue review |
| `frogscope/db/migrations/` | numbered SQL migrations, applied at startup | schema changes only |

Configuration is validated in CI. A malformed YAML file breaks the app at
runtime rather than at import, so `frogscope doctor`, `frogscope rules validate`,
and `frogscope catalogue validate` all run in the workflow.

## Refresh the detection catalogue

Upstream changes continuously; the ASM-relevant subset moves slowly (new
takeover providers and new appliance families, mostly). A review every 180 days
is the default, and `catalogue status` tells you when it is due.

1. **Check what is due.** `frogscope catalogue status` prints the last review
   date, days elapsed, and which checks cannot fire on the data currently
   collected. If nothing is due, stop; a review with no upstream change to
   justify it only adds noise to the diff.
2. **Establish the baseline.** Before reading upstream, run `frogscope catalogue
   coverage` on a recent run. It reports how many of the 103 fingerprints are
   fully evaluable, partly evaluable, and cannot fire. Write those three numbers
   down. They are the comparison point for every later claim about coverage.
3. **Read upstream deliberately.** Use `config/catalogue.yaml` as the map: it
   records the six adopted areas and the five excluded ones, each with a reason.
   Counts observed at the last review are stored under `observed`; a large jump
   in `http/exposed-panels` or `http/takeovers` is the signal to look harder at
   that directory, not proof that anything needs adding.
4. **Adopt or exclude, and say why.** Every adopted upstream area names the file
   it became. Every excluded area carries a reason, because a bare exclusion list
   gets re-litigated at every review. New exclusions need a reason in the same
   commit.
5. **Mind the `require_title` trap.** A panel entry that matches on `tech` or
   `cpe` alone will fire on any site that merely runs the platform, which is the
   WordPress trap: every WordPress site would be reported as an exposed admin
   panel. `catalogue validate` flags a panel with technology matching and no
   title; set `require_title: true` when the product name must also appear in the
   page title, and leave it unset only when the body or header evidence is
   specific enough on its own.
6. **Bump `catalogue_version`** when a review changes detections, so a change in
   scores can be attributed to a catalogue update rather than to the estate
   actually changing.
7. **Record the review.** Update `last_reviewed`, the `observed` counts, the
   adopted and excluded lists, and `catalogue_version` in
   `config/catalogue.yaml`, in the same commit as the detection change.

### Checklist

- [ ] `frogscope catalogue status` says a review is due
- [ ] Baseline captured with `frogscope catalogue coverage` (fully evaluable,
      partly evaluable, cannot fire)
- [ ] Upstream reviewed, adopted and excluded lists updated with reasons
- [ ] `require_title` set wherever a panel matches on technology alone
- [ ] `catalogue_version` bumped
- [ ] `frogscope catalogue validate` passes
- [ ] `frogscope rules validate` passes
- [ ] `frogscope doctor` passes
- [ ] `pytest` passes
- [ ] `ruff check frogscope tests` passes
- [ ] Sample scan ingested and the report read end to end

## Known coverage limitations

The **single largest coverage gap** is path-requested checks. Upstream templates
for `/.git/config`, `/.env`, `/backup.zip`, and every other exposure require
requesting a path the scanner was not given. The pipeline only sees the root
response of each host:port, so those classes cannot be evaluated at all. This is
stated in `config/catalogue.yaml` rather than hidden, and `catalogue coverage`
counts it.

The second gap is input-driven. Checks are written and correct but cannot fire
until the collector returns the field they need:

| Field | Unlocked by | Covers |
|---|---|---|
| `body_preview` | `httpx -body-preview` | credential strings, listable buckets, takeover fingerprints, unauthenticated consoles |
| `tls_version`, `cert_not_after`, `cert_issuer` | `httpx -tls-grab` | certificate expiry, self-signed, hostname mismatch, legacy TLS |
| `favicon_md5` | `httpx -favicon` | product identification where the title is generic or empty |
| `spf`, `dmarc`, `dnssec`, `caa`, `mx` | a DNS collection step | email spoofing protection, DNS hygiene |

A rule that cannot fire is kept visible on purpose: "no findings" must never be
mistaken for "nothing there".

## Code and release discipline

- **Migrations are append-only.** Add a new numbered file under
  `frogscope/db/migrations/`; never edit one that has shipped. Startup applies
  everything above the stored schema version.
- **Classification and scoring stay data.** If a change requires editing Python
  to add a detection, the design has drifted; add a rule or a fingerprint instead.
- **Analysis never touches the network.** Only `scan` and `verify` send packets.
  Ingest, scoring, diffing, and export run offline against stored data.
- **A live scan inherits no stdin.** Every subprocess that reads a target list is
  given `stdin=subprocess.DEVNULL`; the ProjectDiscovery binaries read stdin even
  when a file is passed, and a wrapper that leaves stdin open makes the scan hang.
- **Exports must stay self-contained.** `frogscope export-html` may not reference
  a CDN, a font, or an API; CI greps the output for external `src` and `href`.

## Before a release

```bash
ruff check frogscope tests
pytest
python -m frogscope doctor
python -m frogscope rules validate
python -m frogscope catalogue validate
python -m frogscope init
python -m frogscope ingest examples/demo-scan.csv --project demo --label ci
python -m frogscope report --project demo
python -m frogscope export-html --out /tmp/demo.html
```

The export is only acceptable when a grep for `src="http` and `href="http`
returns nothing: one CDN or font request defeats the point of an offline report.
