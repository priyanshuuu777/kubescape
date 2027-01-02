package opaprocessor

import (
	"context"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	printer "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/require"
)

func TestProcess_CSVPreservesScanWideControlStatus(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	writeFixtureManifests(t, dir)
	scanInfo := &cautils.ScanInfo{InputPatterns: []string{dir}}
	automated := failedDependencyTestFramework()[0]
	// The automated occurrence has no matching resource in the fixture.
	automated.Controls[1].Rules[0].Match[0] = reporthandling.RuleMatchObjects{
		APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"StatefulSet"},
	}
	// Both framework definitions use the same control ID.
	manual := automated
	manual.Name = "manual-framework"
	manual.Controls = []reporthandling.Control{automated.Controls[1]}
	manual.Controls[0].Rules = nil
	manual.Controls[0].Attributes = map[string]any{reporthandling.ActionRequiredAttribute: string(apis.SubStatusManualReview)}
	session := cautils.NewOPASessionObj(ctx, []reporthandling.Framework{manual, automated}, nil, scanInfo, nil)
	session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{}
	require.NoError(t, resourcehandler.CollectResources(ctx, resourcehandler.NewFileResourceHandler(), session, scanInfo))
	processor := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
	require.NoError(t, processor.ProcessRulesListener(ctx, cautils.NewProgressHandler("")))

	summary := session.Report.SummaryDetails
	require.Len(t, summary.Controls, 2)
	for id, control := range summary.Controls {
		t.Logf("top-level %s: %s (%s)", id, control.GetStatus().Status(), control.GetSubStatus())
		require.True(t, control.GetStatus().IsPassed())
	}
	require.Empty(t, session.ScanCoverage.NotEvaluatedControls)
	for _, framework := range summary.Frameworks {
		for id, control := range framework.Controls {
			t.Logf("framework %s %s: %s (%s)", framework.Name, id, control.GetStatus().Status(), control.GetSubStatus())
			require.Equal(t, framework.Name == manual.Name, control.GetStatus().IsSkipped())
		}
	}
	path := filepath.Join(t.TempDir(), "report.csv")
	csvPrinter := printer.NewCsvPrinter(false)
	require.NoError(t, csvPrinter.SetWriter(ctx, path))
	require.NoError(t, csvPrinter.ActionPrint(ctx, session, nil))
	require.NoError(t, csvPrinter.CloseWriter())
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	t.Logf("CSV output:\n%s", contents)
	rows, err := csv.NewReader(strings.NewReader(string(contents))).ReadAll()
	require.NoError(t, err)
	for _, row := range rows[1:] {
		require.False(t, row[1] == manual.Controls[0].ControlID && row[3] == string(apis.StatusSkipped),
			"framework skip leaked into scan-wide CSV: %q", row)
	}
}
