package printer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/require"
)

// TestWriteHTMLReportEvidence renders synthetic fixtures through the real printer.
func TestWriteHTMLReportEvidence(t *testing.T) {
	output := os.Getenv("KUBESCAPE_HTML_EVIDENCE")
	require.NotEmpty(t, output)
	require.NoError(t, os.MkdirAll(output, 0755))

	writeReport := func(name string, session *cautils.OPASessionObj, images []cautils.ImageScanData) {
		t.Helper()
		printer := NewHtmlPrinter(false)
		ctx := context.Background()
		require.NoError(t, printer.SetWriter(ctx, filepath.Join(output, name+".html")))
		defer func() { require.NoError(t, printer.CloseWriter()) }()
		require.NoError(t, printer.ActionPrint(ctx, session, images))
	}

	posture := cautils.NewOPASessionObjMock()
	summary := &posture.Report.SummaryDetails
	summary.Controls = make(reportsummary.ControlSummaries)
	findings := make([]resourcesresults.ResourceAssociatedControl, 0, 50)
	for index := 1; index <= 50; index++ {
		id := fmt.Sprintf("C-%04d", 9000+index)
		name := fmt.Sprintf("Synthetic posture check %02d", index)
		summary.Controls[id] = reportsummary.ControlSummary{
			ControlID: id, Name: name, Score: 40, ScoreFactor: 8,
			StatusCounters: reportsummary.StatusCounters{FailedResources: 1},
			StatusInfo:     apis.StatusInfo{InnerStatus: apis.StatusFailed},
		}
		path := fmt.Sprintf("spec.template.spec.containers[0].securityContext.syntheticSetting%02d", index)
		paths := []string{path}
		if index == 25 {
			paths = make([]string, 0, 75)
			for evidenceIndex := 1; evidenceIndex <= 75; evidenceIndex++ {
				paths = append(paths, fmt.Sprintf("%s.syntheticEvidence%03d", path, evidenceIndex))
			}
		}
		finding := makeControlWithPaths(paths, nil)
		finding.ControlID = id
		finding.Name = name
		finding.Status = apis.StatusInfo{InnerStatus: apis.StatusFailed}
		findings = append(findings, *finding)
	}
	posture.AllResources["synthetic-resource"] = &mockResource{
		kind: "Deployment", name: "synthetic-web", namespace: "demo", id: "synthetic-resource",
	}
	posture.ResourcesResult["synthetic-resource"] = resourcesresults.Result{
		ResourceID: "synthetic-resource", AssociatedControls: findings,
	}
	posture.ScanCoverage = cautils.ScanCoverage{
		CoverageScore: 98, EvaluatedControls: 50, TotalControls: 51, Degraded: true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{{
			ControlID: "C-9099", MissingGVRs: []string{
				"example.invalid/v1/syntheticdiagnostic" + strings.Repeat("abcdefghij", 13) + "coverageend",
			},
		}},
	}
	writeReport("posture", posture, nil)

	var imageMatches []match.Match
	for index := 1; index <= 88; index++ {
		id := fmt.Sprintf("CVE-2099-%04d", index)
		pkg := fmt.Sprintf("synthetic-library-%02d", index)
		if index == 20 {
			pkg = "synthetic-package-" + strings.Repeat("abcdefghij", 14) + "-packageend"
		}
		entry := mdImageMatch(id, "High", pkg, "1.2.3", vulnerability.FixStateFixed, "1.2.4")
		if index == 1 {
			entry = mdWithExploitData(entry, true, 0.63894, 0.99215)
		}
		imageMatches = append(imageMatches, entry)
	}
	images := []cautils.ImageScanData{{
		Image: "registry.example.invalid/demo/web:1.2.3", Matches: match.NewMatches(imageMatches...),
	}}
	writeReport("image", nil, images)

	empty := cautils.NewOPASessionObjMock()
	empty.ScanCoverage = cautils.ScanCoverage{CoverageScore: 100, EvaluatedControls: 1, TotalControls: 1}
	writeReport("posture-full-coverage", empty, nil)
	writeReport("combined", posture, images)
}
