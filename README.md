# GRC Compliance Gap Analyzer

A Python command-line portfolio project that reads security control assessments from CSV, computes a weighted control-status score, ranks remediation gaps, and generates an HTML executive report and optional JSON results.

**Use case:** turn a self-reported control inventory into a repeatable GRC review. This is an educational tool, not a certification assessment, independent audit, evidence validator, or authoritative control library.

![Sample assessment preview based on the bundled CSV](examples/sample_preview.png)

## Try it

Requires Python 3.10 or newer. The analyzer and tests use only Python's standard library; no packages or credentials are needed.

```bash
git clone https://github.com/braelyn225/compliance-analyzer.git
cd compliance-analyzer
python compliance_analyzer.py
```

Open `compliance_report.html` in your browser. To reproduce the checked-in sample report with a fixed assessment date:

```bash
python compliance_analyzer.py sample_controls.csv examples/sample_report.html --as-of 2025-03-01 --json-output examples/sample_report.json
python -m unittest discover -s tests -v
```

For options, run `python compliance_analyzer.py --help`. Use different input and output paths; the tool protects the source CSV from accidental overwrite.

## Sample output

The bundled sample contains 35 educational controls mapped to selected ISO 27001 and NIST CSF identifiers (including legacy CSF identifiers); it is not a complete framework mapping.

| Measure | Result |
|---|---:|
| Controls assessed | 35 |
| Fully implemented | 16 |
| Partially implemented | 10 |
| Not implemented | 9 |
| Weighted status score | 60.0% |
| Open gaps (partial + not implemented) | 19 |
| Reviews needing attention as of Mar 1, 2025 | 10 |

- [Sample HTML report source](examples/sample_report.html) (download to open locally)
- [Sample JSON metrics](examples/sample_report.json)
- [Sample controls CSV](sample_controls.csv)

## How it works

| Stage | Method |
|---|---|
| Load and validate | Require the eight CSV fields; reject malformed records, duplicate framework/control pairs, invalid statuses, and invalid review dates. |
| Analyze | Aggregate controls by framework, domain, status, and owner. |
| Score | Implemented = 1, partially implemented = 0.5, and not implemented = 0. Score = sum of weights / total controls × 100. |
| Prioritize | Domain weight × status multiplier × missing-evidence multiplier. The priority score is a demonstration heuristic rather than a calibrated risk model. |
| Review | Flag blank, future, and older-than-90-day review dates relative to the assessment date. |
| Report | Generate a standalone HTML report with safely escaped CSV fields and optional JSON for downstream analysis. |

Risk-priority thresholds: critical ≥ 8; high ≥ 5; medium ≥ 3; otherwise low. Domain weights are documented in the Python script. The tool does not independently authenticate evidence or validate that controls are operational.

## Input schema

| Column | Example |
|---|---|
| `control_id` | A.5.1 |
| `control_name` | Information security policies |
| `framework` | ISO 27001 |
| `domain` | Governance |
| `status` | Implemented |
| `evidence` | Sample policy approval |
| `owner` | Security team |
| `last_reviewed` | 2025-02-01 |

Accepted status values: `Implemented`, `Partially Implemented`, `Not Implemented`. Evidence and last-reviewed date may be blank; dates must otherwise use YYYY-MM-DD.

## Engineering practices

- Deterministic sample reports through `--as-of`
- CSV schema validation and clear error responses
- HTML output escaping for data supplied by users
- Tests for scoring, prioritization, dates, malformed inputs, escaping, and CLI behavior
- GitHub Actions workflow for tests and report generation
- No credentials, real organization data, or external services required

To regenerate the README preview image, install the optional `matplotlib` package and run `python examples/make_preview.py`.

## Related completed coursework

- IT 140 — Introduction to Scripting
- IT 145 — Foundations in Application Development
- DAD 220 — Introduction to Structured Database Environments
- CS 260 — Data Structures and Algorithms (transfer credit)
- CYB 200 — Cybersecurity Foundations (transfer credit)

These courses provide relevant academic foundations for this independent educational portfolio project; the project is not represented as a submitted course assignment.

## Portfolio

Built as a self-directed cybersecurity/GRC demonstration. See the [GRC portfolio](https://github.com/braelyn225/grc-portfolio) for related risk, audit, access control, and vendor management artifacts.
