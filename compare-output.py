"""Print exact navigation markup and the coverage text extracted from each PDF."""
import difflib
import json
from pathlib import Path
import re


def navigation_markup(revision):
    html = (Path(revision) / "posture.html").read_text()
    return (
        line.strip() + "\n"
        for line in html.splitlines()
        if re.search(r"<nav |</nav>|<li><a href=|<h2\b", line)
    )


print("Generated posture HTML (navigation and section headings)")
print("".join(difflib.unified_diff(
    list(navigation_markup("before")), list(navigation_markup("after")),
    fromfile="before/posture.html", tofile="after/posture.html",
)), end="")

browser = json.loads(Path("browser-results.json").read_text())
for revision, reports in browser["reports"].items():
    for name, result in reports.items():
        links = ", ".join(result["links"]) or "(none)"
        print(f"{revision}/{name}: links={links}; "
              f"keyboard jumps={len(result.get('keyboardLinks', []))}; "
              f"print nav={result['printNavigation'] or '(absent)'}; "
              f"external requests={len(result['externalRequests'])}")

for revision in ("before", "after"):
    for paper in ("a4", "letter"):
        extract = Path(revision) / f"posture-{paper}.txt"
        page = next(
            page for page in extract.read_text().split("\f") if "Scan Coverage" in page
        )
        excerpt = re.search(r"^.*C-9099.*\n(?:^ +\S+ *\n)*", page, re.M)
        assert excerpt, extract
        print(f"\n{extract} (pdftotext -layout)")
        print(excerpt[0], end="")
