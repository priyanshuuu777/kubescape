# Kubescape PR #7748 reproduction

The same fixture renders through `HtmlPrinter.ActionPrint` on upstream `master`
at `d58b12fe46e90c6e12a7538d0144409a62d9ac16` and the PR head at
`0d230f87b9bfa17b5fa0eb2834489dd78d4af05d`.

The synthetic input has 50 posture controls, one long missing-API reason, 75
evidence paths in one failed-resource cell, and 88 image findings. It renders
degraded posture, full-coverage posture, image-only, and combined reports
without a cluster or registry.

## Reproduce

Run from a Kubescape checkout with Git, the Go version in `go.mod`, Node.js 24,
Chrome, Python 3, and Poppler (`pdftotext` and `pdftoppm`).

```sh
git clone https://github.com/kubescape/kubescape.git
git clone --single-branch --branch evidence/pr-7748 \
  https://github.com/priyanshuuu777/kubescape.git html-report-evidence
cd kubescape
bash ../html-report-evidence/reproduce.sh
```

Set `CHROME_PATH` to the Chrome executable if it is outside the default macOS
application path. The run used Chrome 144.0.7559.97 on macOS with a 1280 × 850
viewport. Chrome printed A4 and US Letter at 100% scale with 0.45-inch margins
and browser headers and footers disabled.

The script checks out both pinned revisions in temporary worktrees and runs
the same Go fixture in each. It captures Chrome screenshots, exercises every
rendered navigation link with Tab and Enter, compares report text and section
order, and prints the posture and image reports. It extracts PDF text with
Poppler and renders the A4 page containing Scan Coverage to PNG for each revision.

- [Baseline fixture output](fixture-before.log) and [PR fixture output](fixture-after.log)
- [Browser verification output](browser-results.json)
- [Print-output verification](printed-content-results.json)
- [Generated HTML diff and PDF text excerpts](comparison.log)
- [Baseline generated reports and screenshots](before/) and [PR generated reports and screenshots](after/)

The fixture logs substitute `<evidence-dir>` for the local output directory.
