package osvscanner

import (
	"errors"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/config"
	"github.com/google/osv-scanner/v2/internal/imodels/results"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func TestFinalizeScanResultDetectsSuspiciousPackages(t *testing.T) {
	t.Parallel()

	scanResults := results.ScanResults{
		Inventory: inventory.Inventory{
			Packages: []*extractor.Package{
				{
					Name:     "request",
					PURLType: purl.TypeNPM,
					Version:  "1.0.0",
					Location: extractor.LocationFromPath("package-lock.json"),
				},
				{
					Name:     "requests",
					PURLType: purl.TypeNPM,
					Version:  "1.0.0",
					Location: extractor.LocationFromPath("package-lock.json"),
				},
			},
		},
		ConfigManager: config.Manager{},
	}

	got, err := finalizeScanResult(scanResults, ScannerActions{
		CallAnalysisStates: map[string]bool{},
	})
	if !errors.Is(err, ErrVulnerabilitiesFound) {
		t.Fatalf("finalizeScanResult() error = %v, want %v", err, ErrVulnerabilitiesFound)
	}
	if len(got.SuspiciousPackages) != 1 {
		t.Fatalf("finalizeScanResult() returned %d suspicious packages, want 1", len(got.SuspiciousPackages))
	}
	if got.SuspiciousPackages[0].Verdict != models.SimilarityVerdictSuspicious {
		t.Fatalf("verdict = %q, want %q", got.SuspiciousPackages[0].Verdict, models.SimilarityVerdictSuspicious)
	}
}
