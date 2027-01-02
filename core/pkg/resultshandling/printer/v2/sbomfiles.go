package printer

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
)

var unsafeSBOMFilenameChars = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func sbomFileName(scan cautils.ImageScanData, extension string) string {
	ref := scan.RequestedImage
	if ref == "" {
		ref = scan.Image
	}
	label := unsafeSBOMFilenameChars.ReplaceAllString(ref, "-")
	if len(label) > 80 {
		label = label[:80]
	}
	key := sha256.Sum256([]byte(ref + "\x00" + scan.Platform))
	return fmt.Sprintf("sbom-%s-%x%s", label, key[:12], extension)
}

func writeImageSBOMs(directory *os.Root, names []string, docs []json.RawMessage) (err error) {
	var created []string
	defer func() {
		if err != nil {
			for _, name := range created {
				if removeErr := directory.Remove(name); removeErr != nil {
					err = errors.Join(err, fmt.Errorf("remove incomplete SBOM export %q: %w", name, removeErr))
				}
			}
		}
	}()

	for i, name := range names {
		file, openErr := directory.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return fmt.Errorf("create per-image SBOM %q: %w", name, openErr)
		}
		created = append(created, name)
		_, writeErr := file.Write(docs[i])
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return fmt.Errorf("write per-image SBOM %q: %w", name, err)
		}
	}
	for _, name := range created {
		printer.LogOutputFile(filepath.Join(directory.Name(), name))
	}
	return nil
}
