package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateSBOMOutput(t *testing.T) {
	tests := []struct {
		name      string
		format    string
		scanType  cautils.ScanTypes
		scanImage bool
		hide      bool
		encrypt   bool
		expectErr string
	}{
		{
			name:     "non-sbom format is unaffected",
			format:   printer.JsonFormat,
			scanType: cautils.ScanTypeCluster,
		},
		{
			name:     "image scan emits an sbom without --scan-images",
			format:   printer.CycloneDXFormat,
			scanType: cautils.ScanTypeImage,
		},
		{
			name:      "posture scan with --scan-images emits an sbom",
			format:    printer.CycloneDXFormat,
			scanType:  cautils.ScanTypeCluster,
			scanImage: true,
		},
		{
			name:      "spdx follows the same rules as cyclonedx",
			format:    printer.SPDXFormat,
			scanType:  cautils.ScanTypeRepo,
			scanImage: true,
		},
		{
			name:      "posture scan without --scan-images is rejected",
			format:    printer.CycloneDXFormat,
			scanType:  cautils.ScanTypeCluster,
			expectErr: "add --scan-images",
		},
		{
			name:      "--hide is rejected because the sbom cannot be anonymized",
			format:    printer.CycloneDXFormat,
			scanType:  cautils.ScanTypeCluster,
			scanImage: true,
			hide:      true,
			expectErr: "not supported with --hide or --encrypt",
		},
		{
			name:      "--encrypt is rejected because the sbom cannot be anonymized",
			format:    printer.SPDXFormat,
			scanType:  cautils.ScanTypeCluster,
			scanImage: true,
			encrypt:   true,
			expectErr: "not supported with --hide or --encrypt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				ScanImages:        tt.scanImage,
				Hide:              tt.hide,
				EncryptionEnabled: tt.encrypt,
			}
			scanInfo.ScanType = tt.scanType

			err := validateSBOMOutput(scanInfo, tt.format)

			if tt.expectErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.expectErr)
		})
	}
}

func syntheticSBOMImage(repo, tag, digit string) cautils.ImageScanData {
	ref := repo + ":" + tag
	digest := "sha256:" + strings.Repeat(digit, 64)
	app := pkg.Package{Name: "app-" + digit, Version: "1.0.0", Type: pkg.NpmPkg, PURL: "pkg:npm/app-" + digit + "@1.0.0"}
	lib := pkg.Package{Name: "lib", Version: "2.0.0", Type: pkg.NpmPkg, PURL: "pkg:npm/lib@2.0.0"}
	app.SetID()
	lib.SetID()
	return cautils.ImageScanData{Image: ref, SBOM: &sbom.SBOM{
		Source:        source.Description{ID: digit, Name: repo, Version: tag, Metadata: source.ImageMetadata{UserInput: ref, ID: digest, ManifestDigest: digest, Tags: []string{ref}, RepoDigests: []string{repo + "@" + digest}, OS: "linux", Architecture: "amd64"}},
		Artifacts:     sbom.Artifacts{Packages: pkg.NewCollection(app, lib)},
		Relationships: []artifact.Relationship{{From: lib, To: app, Type: artifact.DependencyOfRelationship}},
		Descriptor:    sbom.Descriptor{Name: "syft", Version: "1.55.0"},
	}}
}

func TestPerImageSBOMOutput(t *testing.T) {
	images := []cautils.ImageScanData{
		syntheticSBOMImage("registry.example/alpha/app", "1.0", "a"),
		syntheticSBOMImage("registry.example/beta/app", "2.0", "b"),
	}
	for _, format := range []string{printer.CycloneDXFormat, printer.SPDXFormat} {
		t.Run(format, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			ext := printer.FormatOutputExt[format]
			render := func(output string, perImage bool, data []cautils.ImageScanData) error {
				t.Helper()
				printers, err := GetOutputPrinters(&cautils.ScanInfo{
					ScanType: cautils.ScanTypeImage, Format: format, Output: output, SBOMPerImage: perImage,
				}, ctx, "")
				require.NoError(t, err)
				require.Len(t, printers, 1)
				err = printers[0].ActionPrint(ctx, nil, data)
				require.NoError(t, closePrinters(printers...))
				return err
			}
			defaultOutput := filepath.Join(t.TempDir(), "sbom"+ext)
			require.NoError(t, render(defaultOutput, false, images))
			raw, err := os.ReadFile(defaultOutput)
			require.NoError(t, err)
			var array []map[string]any
			require.NoError(t, json.Unmarshal(raw, &array))
			require.Len(t, array, 2)

			require.NoError(t, render(dir, true, images[1:]))
			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, files, 1)
			second := filepath.Join(dir, files[0].Name())
			old, err := os.ReadFile(second)
			require.NoError(t, err)
			require.ErrorIs(t, render(dir, true, images), os.ErrExist)
			files, err = os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, files, 1)
			preserved, err := os.ReadFile(second)
			require.NoError(t, err)
			assert.Equal(t, old, preserved)
			require.NoError(t, os.Remove(second))

			require.NoError(t, render(dir, true, append([]cautils.ImageScanData{{}}, images...)))
			files, err = os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, files, 2)
			for i, file := range files {
				require.True(t, strings.HasSuffix(file.Name(), ext))
				raw, err := os.ReadFile(filepath.Join(dir, file.Name()))
				require.NoError(t, err)
				var standalone map[string]any
				require.NoError(t, json.Unmarshal(raw, &standalone))
				for _, doc := range []map[string]any{array[i], standalone} {
					switch format {
					case printer.CycloneDXFormat:
						require.Equal(t, "1.7", doc["specVersion"])
						require.NotEmpty(t, doc["serialNumber"])
						delete(doc, "serialNumber")
						delete(doc["metadata"].(map[string]any), "timestamp")
					case printer.SPDXFormat:
						require.Equal(t, "SPDX-2.3", doc["spdxVersion"])
						require.NotEmpty(t, doc["documentNamespace"])
						delete(doc, "documentNamespace")
						delete(doc["creationInfo"].(map[string]any), "created")
					}
				}
				assert.Equal(t, array[i], standalone)
			}

			emptyDir := t.TempDir()
			require.ErrorContains(t, render(emptyDir, true, []cautils.ImageScanData{{}}), "no SBOM data")
			files, err = os.ReadDir(emptyDir)
			require.NoError(t, err)
			require.Empty(t, files)
		})
	}
}

func TestValidatePerImageSBOMOutput(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	for _, tc := range []struct {
		name, format, output, wantError string
	}{
		{"directory", "cyclonedx-json", dir, ""},
		{"missing output", "spdx-json", "", "existing --output directory"},
		{"file output", "spdx-json", file, "is not a directory"},
		{"unsupported format", "json", dir, "requires exactly one format"},
		{"mixed formats", "json,spdx-json", dir, "requires exactly one format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateOutputPrinters(&cautils.ScanInfo{
				ScanType: cautils.ScanTypeImage, Format: tc.format, Output: tc.output, SBOMPerImage: true,
			})
			if tc.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
		})
	}
}
