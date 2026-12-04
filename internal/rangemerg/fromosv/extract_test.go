package fromosv

import (
	"testing"

	"github.com/google/osv-scanner/v2/internal/rangemerg"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func semverRange(events ...*osvschema.Event) *osvschema.Range {
	return &osvschema.Range{Type: osvschema.Range_SEMVER, Events: events}
}

func affectedPackage(ecosystem, name string, ranges ...*osvschema.Range) *osvschema.Affected {
	return &osvschema.Affected{
		Package: &osvschema.Package{Name: name, Ecosystem: ecosystem},
		Ranges:  ranges,
	}
}

func TestHitsFromPackageMergesAdvisoryFamily(t *testing.T) {
	t.Parallel()

	pkg := models.PackageVulns{
		Package: models.PackageInfo{Name: "left-pad", Ecosystem: "npm", Version: "1.4.0"},
		Groups:  []models.GroupInfo{{IDs: []string{"CVE-1", "GHSA-1"}}},
		Vulnerabilities: []*osvschema.Vulnerability{
			{
				Id: "CVE-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "left-pad", semverRange(
					&osvschema.Event{Introduced: "1.0.0"},
					&osvschema.Event{Fixed: "2.0.0"},
				))},
			},
			{
				Id: "GHSA-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "left-pad", semverRange(
					&osvschema.Event{Introduced: "1.5.0"},
					&osvschema.Event{Fixed: "2.5.0"},
				))},
			},
		},
	}

	sets := MergePackage(pkg, DefaultSourceRanks, rangemerg.LexicalOrder)
	if len(sets) != 1 {
		t.Fatalf("got %d sets, want 1 merged advisory family", len(sets))
	}

	set := sets[0]
	if set.Family != "CVE-1" {
		t.Fatalf("family = %q, want CVE-1 as the stable group ID", set.Family)
	}

	if len(set.Ranges) != 1 {
		t.Fatalf("ranges = %+v, want one unioned range", set.Ranges)
	}

	want := rangemerg.Interval{
		Lower: rangemerg.Endpoint{Version: "1.0.0", Kind: rangemerg.EndpointInclusive},
		Upper: rangemerg.Endpoint{Version: "2.5.0", Kind: rangemerg.EndpointExclusive},
	}
	if set.Ranges[0] != want {
		t.Fatalf("merged range = %+v, want %+v", set.Ranges[0], want)
	}

	ids := DedupAdvisories(set)
	if len(ids) != 2 || ids[0] != "CVE-1" || ids[1] != "GHSA-1" {
		t.Fatalf("deduped advisories = %v, want [CVE-1 GHSA-1]", ids)
	}
}

func TestHitsFromPackageKeepsEmptyRangeAsProvenance(t *testing.T) {
	t.Parallel()

	pkg := models.PackageVulns{
		Package: models.PackageInfo{Name: "left-pad", Ecosystem: "npm", Version: "1.4.0"},
		Groups:  []models.GroupInfo{{IDs: []string{"CVE-1"}}},
		Vulnerabilities: []*osvschema.Vulnerability{
			{
				Id: "CVE-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "left-pad",
					semverRange(
						&osvschema.Event{Introduced: "1.0.0"},
						&osvschema.Event{Fixed: "2.0.0"},
					),
					// A range whose only segment starts and ends on the same
					// exclusive version contributes an empty interval.
					semverRange(
						&osvschema.Event{Introduced: "3.0.0"},
						&osvschema.Event{Fixed: "3.0.0"},
					),
				)},
			},
		},
	}

	sets := MergePackage(pkg, DefaultSourceRanks, rangemerg.LexicalOrder)
	if len(sets) != 1 {
		t.Fatalf("got %d sets, want 1", len(sets))
	}

	if len(sets[0].Ranges) != 1 {
		t.Fatalf("ranges = %+v, empty interval must not be merged", sets[0].Ranges)
	}

	provenance := sets[0].Provenance(rangemerg.LexicalOrder)
	if len(provenance) != 2 {
		t.Fatalf("provenance = %d entries, want 2 so the empty range stays traceable", len(provenance))
	}

	emptyEntries := 0
	for _, entry := range provenance {
		if entry.Empty {
			emptyEntries++
		}
	}

	if emptyEntries != 1 {
		t.Fatalf("empty provenance entries = %d, want 1", emptyEntries)
	}
}

func TestHitsFromPackageSeparatesComponentsAndFamilies(t *testing.T) {
	t.Parallel()

	pkg := models.PackageVulns{
		Package: models.PackageInfo{Name: "left-pad", Ecosystem: "npm", Version: "1.4.0"},
		Groups: []models.GroupInfo{
			{IDs: []string{"CVE-1"}},
			{IDs: []string{"CVE-2"}},
		},
		Vulnerabilities: []*osvschema.Vulnerability{
			{
				Id:       "CVE-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "left-pad", semverRange(&osvschema.Event{Introduced: "0"}))},
			},
			{
				Id:       "CVE-2",
				Affected: []*osvschema.Affected{affectedPackage("npm", "other-pad", semverRange(&osvschema.Event{Introduced: "0"}))},
			},
		},
	}

	hits := HitsFromPackage(pkg, DefaultSourceRanks)
	if len(hits) != 1 {
		t.Fatalf("got %d hits, want 1 after filtering advisories for other components", len(hits))
	}

	if hits[0].Advisory.ID != "CVE-1" {
		t.Fatalf("hit advisory = %q, want CVE-1", hits[0].Advisory.ID)
	}
}

func TestAdvisorySourceAndRank(t *testing.T) {
	t.Parallel()

	pkg := models.PackageVulns{
		Package: models.PackageInfo{Name: "lib", Ecosystem: "npm", Version: "1.0.0"},
		Groups:  []models.GroupInfo{{IDs: []string{"GHSA-1", "UBUNTU-CVE-1"}}},
		Vulnerabilities: []*osvschema.Vulnerability{
			{
				Id:       "GHSA-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "lib", semverRange(&osvschema.Event{Introduced: "0"}))},
			},
			{
				Id:       "UBUNTU-CVE-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "lib", semverRange(&osvschema.Event{Introduced: "0"}))},
			},
		},
	}

	sets := MergePackage(pkg, DefaultSourceRanks, rangemerg.LexicalOrder)
	if len(sets) != 1 {
		t.Fatalf("got %d sets, want 1", len(sets))
	}

	if got := sets[0].Primary.Advisory.ID; got != "GHSA-1" {
		t.Fatalf("primary = %q, want GHSA-1 from the higher-ranked source", got)
	}
}

func TestHitsFromPackageSplitsMultiSegmentRange(t *testing.T) {
	t.Parallel()

	pkg := models.PackageVulns{
		Package: models.PackageInfo{Name: "left-pad", Ecosystem: "npm", Version: "1.4.0"},
		Groups:  []models.GroupInfo{{IDs: []string{"CVE-1"}}},
		Vulnerabilities: []*osvschema.Vulnerability{
			{
				Id: "CVE-1",
				Affected: []*osvschema.Affected{affectedPackage("npm", "left-pad", semverRange(
					&osvschema.Event{Introduced: "1.0.0"},
					&osvschema.Event{Fixed: "1.2.0"},
					&osvschema.Event{Introduced: "1.5.0"},
					&osvschema.Event{LastAffected: "1.8.0"},
				))},
			},
		},
	}

	hits := HitsFromPackage(pkg, DefaultSourceRanks)
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2 segments from one range", len(hits))
	}

	wantFirst := rangemerg.Interval{
		Lower: rangemerg.Endpoint{Version: "1.0.0", Kind: rangemerg.EndpointInclusive},
		Upper: rangemerg.Endpoint{Version: "1.2.0", Kind: rangemerg.EndpointExclusive},
	}
	if hits[0].Interval != wantFirst {
		t.Fatalf("first segment = %+v, want %+v", hits[0].Interval, wantFirst)
	}

	wantSecond := rangemerg.Interval{
		Lower: rangemerg.Endpoint{Version: "1.5.0", Kind: rangemerg.EndpointInclusive},
		Upper: rangemerg.Endpoint{Version: "1.8.0", Kind: rangemerg.EndpointInclusive},
	}
	if hits[1].Interval != wantSecond {
		t.Fatalf("second segment = %+v, want %+v", hits[1].Interval, wantSecond)
	}

	if hits[0].Precision != rangemerg.PrecisionExact {
		t.Fatalf("precision = %v, want PrecisionExact for a bounded semver range", hits[0].Precision)
	}
}
