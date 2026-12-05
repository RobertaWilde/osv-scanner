package namesimilarity

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func TestDetect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		packages     []Package
		wantReason   string
		wantFindings int
	}{
		{
			name: "edit_distance_one",
			packages: []Package{
				{Name: "request", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "requests", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantReason:   models.SimilarityReasonEditDistance,
			wantFindings: 1,
		},
		{
			name: "edit_distance_one_across_bucket_boundary",
			packages: []Package{
				{Name: "lodsh", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "lodash", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantReason:   models.SimilarityReasonEditDistance,
			wantFindings: 1,
		},
		{
			name: "homoglyph_unicode",
			packages: []Package{
				{Name: "paypal", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "раураl", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantReason:   models.SimilarityReasonHomoglyph,
			wantFindings: 1,
		},
		{
			name: "namespace_impersonation",
			packages: []Package{
				{Name: "@foo/pkg", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "@fo/pkg", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantReason:   models.SimilarityReasonNamespaceImpersonation,
			wantFindings: 1,
		},
		{
			name: "namespace_impersonation_with_long_scope",
			packages: []Package{
				{Name: "@foobar/pkg", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "@foobaz/pkg", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantReason:   models.SimilarityReasonNamespaceImpersonation,
			wantFindings: 1,
		},
		{
			name: "different_scope",
			packages: []Package{
				{Name: "@foo/pkg", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "@bar/pkg", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantFindings: 0,
		},
		{
			name: "exact_name_different_source",
			packages: []Package{
				{Name: "left-pad", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "left-pad", Ecosystem: "npm", Source: "b/package-lock.json"},
			},
			wantFindings: 0,
		},
		{
			name: "different_ecosystem",
			packages: []Package{
				{Name: "request", Ecosystem: "npm", Source: "a/package-lock.json"},
				{Name: "requests", Ecosystem: "PyPI", Source: "b/requirements.txt"},
			},
			wantFindings: 0,
		},
		{
			name: "numeric_suffix_variant",
			packages: []Package{
				{Name: "protocol-http", Ecosystem: "RubyGems", Source: "a/Gemfile.lock"},
				{Name: "protocol-http1", Ecosystem: "RubyGems", Source: "b/Gemfile.lock"},
			},
			wantFindings: 0,
		},
		{
			name: "same_git_repository_with_different_scheme",
			packages: []Package{
				{Name: "https://github.com/boostorg/boost", Ecosystem: "GIT", Source: "a/osv-scanner.json"},
				{Name: "http://github.com/boostorg/boost", Ecosystem: "GIT", Source: "b/osv-scanner.json"},
			},
			wantFindings: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			findings := Detect(tt.packages)
			if len(findings) != tt.wantFindings {
				t.Fatalf("Detect() returned %d findings, want %d: %#v", len(findings), tt.wantFindings, findings)
			}
			if tt.wantFindings == 0 {
				return
			}
			if len(findings[0].Reasons) == 0 || findings[0].Reasons[0] != tt.wantReason {
				t.Fatalf("Detect() reason = %v, want %q", findings[0].Reasons, tt.wantReason)
			}
			if findings[0].Verdict != models.SimilarityVerdictSuspicious {
				t.Fatalf("Detect() verdict = %q, want %q", findings[0].Verdict, models.SimilarityVerdictSuspicious)
			}
		})
	}
}

//nolint:paralleltest // This test measures wall-clock time without competing tests.
func TestDetect100kPackagesWithinThreeSeconds(t *testing.T) {
	testutility.SkipIfShort(t)

	packages := make([]Package, 0, 100_000)
	for i := range 100_000 {
		packages = append(packages, Package{
			Name:      fmt.Sprintf("registry.example.com/owner-%04d/package-%05d", i%10_000, i),
			Ecosystem: "Go",
			Source:    fmt.Sprintf("lockfile-%d", i),
		})
	}

	start := time.Now()
	_ = Detect(packages)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Detect(100k packages) took %s, want <= 3s", elapsed)
	}
}
