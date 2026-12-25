import csv
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

import compliance_analyzer as analyzer

ROOT = Path(__file__).resolve().parents[1]


def sample_row(**changes):
    row = dict(control_id="T-1", control_name="Sample control", framework="Sample framework",
               domain="Technology", status="Partially Implemented", evidence="",
               owner="Security team", last_reviewed="2025-01-01")
    row.update(changes)
    return row


class AnalyzerTests(unittest.TestCase):
    def write_csv(self, directory, rows, columns=None):
        target = Path(directory) / "controls.csv"
        with target.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=columns or analyzer.REQUIRED_COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        return target

    def test_bundled_sample_metrics(self):
        controls = analyzer.load_controls(ROOT / "sample_controls.csv")
        metrics = analyzer.analyze_compliance(controls, date(2025, 3, 1))
        self.assertEqual(metrics["total"], 35)
        self.assertEqual((metrics["implemented"], metrics["partial"], metrics["not_implemented"]),
                         (16, 10, 9))
        self.assertEqual(metrics["score"], 60.0)
        self.assertEqual(metrics["frameworks"]["ISO 27001"]["score"], 57.5)
        self.assertEqual(len(metrics["gaps"]), 19)
        self.assertEqual(len(metrics["stale_reviews"]), 10)

    def test_priority_heuristic_and_nonmutation(self):
        rows = [sample_row(control_id="1", status="Not Implemented"),
                sample_row(control_id="2", domain="Physical", evidence="Example")]
        prioritized = analyzer.prioritize_gaps(rows)
        self.assertEqual([r["risk_score"] for r in prioritized], [15.0, 2.0])
        self.assertEqual([r["priority"] for r in prioritized], ["CRITICAL", "LOW"])
        self.assertNotIn("risk_score", rows[0])

    def test_stale_and_future_review_dates(self):
        rows = [sample_row(control_id="1", last_reviewed="2024-01-01"),
                sample_row(control_id="2", last_reviewed=""),
                sample_row(control_id="3", last_reviewed="2025-03-02"),
                sample_row(control_id="4", last_reviewed="2025-01-01")]
        result = analyzer.analyze_compliance(rows, date(2025, 3, 1))
        self.assertEqual([c["control_id"] for c in result["stale_reviews"]], ["1", "2", "3"])
        self.assertEqual(result["stale_reviews"][2]["review_reason"], "Review date after assessment")

    def test_validation_rejects_empty_and_wrong_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = self.write_csv(tmp, [])
            with self.assertRaisesRegex(ValueError, "no control records"):
                analyzer.load_controls(f)
            f.write_text("control_id,status\nT-1,Implemented\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Missing columns"):
                analyzer.load_controls(f)

    def test_validation_rejects_invalid_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            for row, expected in [
                (sample_row(status="Unknown"), "invalid status"),
                (sample_row(owner=""), "cannot be blank"),
                (sample_row(last_reviewed="2025/01/01"), "YYYY-MM-DD"),
            ]:
                f = self.write_csv(tmp, [row])
                with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                    analyzer.load_controls(f)

    def test_validation_rejects_duplicates_and_extra_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = self.write_csv(tmp, [sample_row(), sample_row()])
            with self.assertRaisesRegex(ValueError, "duplicate framework/control"):
                analyzer.load_controls(f)
            f = self.write_csv(tmp, [sample_row()])
            f.write_text(f.read_text().rstrip("\n")+",extra\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incorrect number of fields"):
                analyzer.load_controls(f)

    def test_report_escapes_untrusted_fields(self):
        payload = '<script>alert(1)</script>'
        controls = [sample_row(control_id=payload, control_name=payload, framework=payload,
                               domain=payload, owner=payload, last_reviewed="")]
        metrics = analyzer.analyze_compliance(controls, date(2025, 3, 1))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"report.html"
            analyzer.generate_report(metrics, analyzer.prioritize_gaps(metrics["gaps"]), path)
            html = path.read_text(encoding="utf-8")
            self.assertNotIn(payload, html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_cli_creates_report_from_other_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, str(ROOT/"compliance_analyzer.py"),
                                     "--as-of", "2025-03-01", "--json-output", "result.json"],
                                    cwd=tmp, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(tmp)/"compliance_report.html").is_file())
            metrics = json.loads((Path(tmp)/"result.json").read_text())
            self.assertEqual(metrics["score"], 60.0)

    def test_cli_rejects_overwriting_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = self.write_csv(tmp, [sample_row()])
            original = f.read_bytes()
            result = analyzer.main([str(f), str(f)])
            self.assertEqual(result, 1)
            self.assertEqual(f.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
