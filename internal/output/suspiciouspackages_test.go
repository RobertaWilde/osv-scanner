package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/pkg/models"
)

func TestPrintSuspiciousPackagesTable(t *testing.T) {
	t.Parallel()

	result := &models.VulnerabilityResults{
		SuspiciousPackages: []models.SuspiciousPackage{
			{
				PackageName:      "paypal",
				SimilarCandidate: "раураl",
				Similarity:       1,
				Verdict:          models.SimilarityVerdictSuspicious,
				Ecosystem:        "npm",
				Reasons:          []string{models.SimilarityReasonHomoglyph},
			},
		},
	}

	var outputWriter bytes.Buffer
	printSuspiciousPackagesTable(&outputWriter, 0, result, false)

	got := outputWriter.String()
	for _, want := range []string{
		"PACKAGE NAME",
		"SIMILAR CANDIDATE",
		"SIMILARITY",
		"VERDICT",
		"paypal",
		"раураl",
		"1.00",
		"suspicious (homoglyph)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("output does not contain %q:\n%s", want, got)
		}
	}
}
