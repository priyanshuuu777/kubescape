#!/usr/bin/env bash
set -euo pipefail

evidence_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git rev-parse --show-toplevel)
scratch_dir=$(mktemp -d)
before=d58b12fe46e90c6e12a7538d0144409a62d9ac16
after=0d230f87b9bfa17b5fa0eb2834489dd78d4af05d
printer_dir=core/pkg/resultshandling/printer/v2
fixture_path=$printer_dir/html_report_evidence_local_test.go

cleanup() {
  for revision in before after; do
    if [[ -f "$scratch_dir/$revision/.git" ]]; then
      rm -f -- "$scratch_dir/$revision/$fixture_path"
      git -C "$repo" worktree remove "$scratch_dir/$revision"
    fi
  done
  rm -rf -- "$scratch_dir"
}
trap cleanup EXIT

if ! git cat-file -e "$before^{commit}" 2>/dev/null; then
  git fetch https://github.com/kubescape/kubescape.git "$before"
fi
if ! git cat-file -e "$after^{commit}" 2>/dev/null; then
  git fetch https://github.com/kubescape/kubescape.git refs/pull/7748/head
fi
git worktree add --detach "$scratch_dir/before" "$before"
git worktree add --detach "$scratch_dir/after" "$after"

for revision in before after; do
  (
    cd "$scratch_dir/$revision"
    git log -1 --format="$revision %H"
    cp "$evidence_dir/fixture_test.go" "$fixture_path"
    KUBESCAPE_HTML_EVIDENCE="$evidence_dir/$revision" \
      go test -p 2 -count=1 -v "./$printer_dir" -run '^TestWriteHTMLReportEvidence$'
    for report in posture image posture-full-coverage combined; do
      test -s "$evidence_dir/$revision/$report.html"
    done
  ) 2>&1 | python3 -u -c '
import sys
for line in sys.stdin:
    print(line.replace(sys.argv[1], "<evidence-dir>"), end="")
' "$evidence_dir" | tee "$evidence_dir/fixture-$revision.log"
done

cd "$evidence_dir"
node verify-in-chrome.mjs
python3 verify-printed-content.py
python3 compare-output.py | tee comparison.log

for revision in before after; do
  coverage_page=$(python3 -c 'import json, sys; print(json.load(open("printed-content-results.json"))[sys.argv[1]]["posture-a4"]["coverage_page"])' "$revision")
  pdftoppm -r 110 -f "$coverage_page" -l "$coverage_page" -singlefile -png \
    "$revision/posture-a4.pdf" "$revision/posture-a4-coverage"
done
