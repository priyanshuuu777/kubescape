"""Check text extracted from Chrome's print output for the synthetic fixtures."""
import json
from pathlib import Path
import re
import subprocess

results = {}
diagnostic = (
    "example.invalid/v1/syntheticdiagnostic" + "abcdefghij" * 13 + "coverageend"
)
package = "synthetic-package-" + "abcdefghij" * 14 + "-packageend"

for revision in ("before", "after"):
    results[revision] = {}
    for size in ("a4", "letter"):
        for report in ("posture", "image"):
            path = Path(revision) / f"{report}-{size}.pdf"
            output = path.with_suffix(".txt")
            subprocess.run(["pdftotext", "-layout", str(path), str(output)], check=True)
            pages = output.read_text().rstrip("\f").split("\f")
            full_text = "\n".join(pages)
            compact = re.sub(r"[\s\u2010\u00ad]+", "", full_text)
            metrics = {"pages": len(pages)}
            if report == "posture":
                for label in ("Summary:", "Details", "Scan Coverage", "Failed Resources:"):
                    assert full_text.count(label) == 1, (path, label)
                assert "Evaluated 50 of 51 controls" in full_text, path
                assert {int(id_) for id_ in re.findall(r"C-90(\d\d)", full_text)} == {
                    *range(1, 51), 99
                }, path
                for index in range(1, 51):
                    assert f"syntheticSetting{index:02d}" in compact, (path, index)
                assert re.findall(r"syntheticEvidence(\d{3})", compact) == [
                    f"{index:03d}" for index in range(1, 76)
                ], path
                metrics["full_coverage_diagnostic"] = diagnostic in compact
                assert metrics["full_coverage_diagnostic"] == (revision == "after"), path
                metrics["coverage_page"] = next(
                    number for number, page in enumerate(pages, 1) if "Scan Coverage" in page
                )
                metrics["assisted_remediation_header_pages"] = [
                    number for number, page in enumerate(pages, 1) if "Assisted Remediation" in page
                ]
                metrics["tall_cell_pages"] = [
                    number for number, page in enumerate(pages, 1) if "syntheticEvidence" in page
                ]
                assert len(metrics["tall_cell_pages"]) > 1, path
            else:
                for label in ("Images scanned:", "Vulnerabilities:"):
                    assert full_text.count(label) == 1, (path, label)
                assert "registry.example.invalid/demo/web:1.2.3" in full_text, path
                assert "63.9% (99th)" in full_text, path
                assert re.findall(r"CVE-2099-\d{4}", full_text) == [
                    f"CVE-2099-{index:04d}" for index in range(1, 89)
                ], path
                raw = subprocess.check_output(['pdftotext', '-raw', str(path), '-'], text=True)
                assert package in re.sub(r'\s+', '', raw), path
                metrics["vulnerability_header_pages"] = [
                    number for number, page in enumerate(pages, 1) if "Fixed In" in page
                ]
                assert len(metrics["vulnerability_header_pages"]) == len(pages), path

            assert "Summary Details Scan Coverage Failed Resources" not in full_text, path
            assert "Images scanned Vulnerabilities" not in full_text, path
            results[revision][f"{report}-{size}"] = metrics

Path("printed-content-results.json").write_text(json.dumps(results, indent=2) + "\n")
print(json.dumps(results, indent=2))
