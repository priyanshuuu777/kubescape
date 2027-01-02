package printer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/spdxjson"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
)

const (
	spdxOutputFile = "sbom"
)

var _ printer.IPrinter = &SPDXPrinter{}

type SPDXPrinter struct {
	PerImage  bool
	directory *os.Root
	writer    *os.File
}

func NewSPDXPrinter() *SPDXPrinter {
	return &SPDXPrinter{}
}

func (sp *SPDXPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if sp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	if sp.PerImage {
		var err error
		sp.directory, err = os.OpenRoot(strings.TrimSpace(outputFile))
		return err
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.SPDXFormat, outputFile, spdxOutputFile)
	if explicitOutput {
		var err error
		sp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	sp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (sp *SPDXPrinter) Score(score float32) {}

func (sp *SPDXPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if sp == nil {
		return fmt.Errorf("failed to write spdx-json results: printer is nil")
	}
	if len(imageScanData) == 0 {
		logger.L().Ctx(ctx).Error("spdx-json output requires scanned images")
		return fmt.Errorf("spdx-json output requires scanned images")
	}
	if sp.writer == nil && sp.directory == nil {
		return fmt.Errorf("failed to write spdx-json output: output writer is nil")
	}

	encoder, err := spdxjson.NewFormatEncoderWithConfig(spdxjson.DefaultEncoderConfig())
	if err != nil {
		logger.L().Ctx(ctx).Error("failed to create spdx-json encoder", helpers.Error(err))
		return err
	}

	var encodedDocs []json.RawMessage
	var names []string
	for _, scan := range imageScanData {
		if scan.SBOM == nil {
			logger.L().Ctx(ctx).Warning("skipping image with no SBOM data available for spdx-json output")
			continue
		}

		data, err := format.Encode(*scan.SBOM, encoder)
		if err != nil {
			logger.L().Ctx(ctx).Error("failed to encode SBOM as spdx-json", helpers.Error(err))
			return err
		}

		encodedDocs = append(encodedDocs, json.RawMessage(data))
		if sp.directory != nil {
			names = append(names, sbomFileName(scan, printer.SPDXOutputExt))
		}
	}

	if len(encodedDocs) == 0 {
		logger.L().Ctx(ctx).Error("no SBOM data available for spdx-json output")
		return fmt.Errorf("no SBOM data available for spdx-json output")
	}

	if sp.directory != nil {
		return writeImageSBOMs(sp.directory, names, encodedDocs)
	}

	var outputBytes []byte
	if len(encodedDocs) == 1 {
		outputBytes = encodedDocs[0]
	} else {
		outputBytes, err = json.MarshalIndent(encodedDocs, "", "  ")
		if err != nil {
			logger.L().Ctx(ctx).Error("failed to marshal multi-image spdx-json output", helpers.Error(err))
			return err
		}
	}

	if err := printer.PrepareOutput(sp.writer); err != nil {
		return err
	}
	if _, err := sp.writer.Write(outputBytes); err != nil {
		logger.L().Ctx(ctx).Error("failed to write spdx-json output", helpers.Error(err))
		return err
	}

	printer.LogOutputFile(sp.writer.Name())
	return nil
}

func (sp *SPDXPrinter) PrintNextSteps() {}

// CloseWriter closes the SPDX output writer, returning any error from flushing or closing.
func (sp *SPDXPrinter) CloseWriter() error {
	if sp != nil && sp.directory != nil {
		return sp.directory.Close()
	}
	if sp != nil && sp.writer != nil && sp.writer != os.Stdout {
		return printer.CloseOutput(sp.writer)
	}
	return nil
}
