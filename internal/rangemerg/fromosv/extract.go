// Package fromosv adapts OSV schema vulnerability records and scanner result
// packages into the schema-neutral Hit values consumed by rangemerg.
package fromosv

import (
	"slices"
	"strings"

	"github.com/google/osv-scanner/v2/internal/rangemerg"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

// SourceRanks maps advisory origins to a priority rank; higher ranks win when
// several advisories contribute ranges to the same merged set. Origins absent
// from the map get rank zero.
type SourceRanks map[string]int

// DefaultSourceRanks ranks well-known advisory origins. Upstream databases and
// the central OSV index outrank redistributed distribution trackers, which
// commonly re-publish the same advisory with a coarser range.
var DefaultSourceRanks = SourceRanks{
	"osv.dev":      40,
	"nvd.nist.gov": 40,
	"ghsa":         30,
	"github":       30,
	"rustsec":      30,
	"go":           30,
	"debian":       20,
	"ubuntu":       20,
	"alpine":       20,
	"rhel":         20,
	"rocky":        20,
	"amazon":       20,
	"alma":         20,
	"suse":         20,
}

// HitsFromPackage converts every matching advisory range of a package into a
// Hit. The advisory family is taken from the group that already links aliased
// advisories together, so ranges of aliases of the same advisory end up in the
// same merged set. Groups without an entry for an advisory fall back to the
// advisory ID as its family.
func HitsFromPackage(pkg models.PackageVulns, ranks SourceRanks) []rangemerg.Hit {
	families := familyByID(pkg.Groups)
	hits := make([]rangemerg.Hit, 0)

	component := rangemerg.ComponentID{
		Ecosystem: pkg.Package.Ecosystem,
		Name:      pkg.Package.Name,
		Purl:      pkg.Package.PURL,
	}

	for _, vuln := range pkg.Vulnerabilities {
		family := families[vuln.GetId()]
		if family == "" {
			family = vuln.GetId()
		}

		source := advisorySource(vuln)
		rank := ranks.rank(source)

		for _, affected := range vuln.GetAffected() {
			if affected.GetPackage() == nil || !samePackage(affected.GetPackage(), component) {
				continue
			}

			for rangeIndex, advisoryRange := range affected.GetRanges() {
				intervals := intervalsFromEvents(advisoryRange)
				precision := precisionOf(advisoryRange)

				for eventIndex, interval := range intervals {
					hits = append(hits, rangemerg.Hit{
						Component: component,
						Advisory: rangemerg.AdvisoryRef{
							ID:         vuln.GetId(),
							Source:     source,
							RangeIndex: rangeIndex,
							EventIndex: eventIndex,
						},
						Family:     family,
						Interval:   interval,
						SourceRank: rank,
						Precision:  precision,
					})
				}
			}
		}
	}

	return hits
}

// familyByID maps each advisory ID to the stable ID of its alias group, using
// the first ID in the sorted group so every alias resolves to the same family.
func familyByID(groups []models.GroupInfo) map[string]string {
	families := make(map[string]string)

	for _, group := range groups {
		if len(group.IDs) == 0 {
			continue
		}

		family := group.IDs[0]
		for _, id := range group.IDs {
			families[id] = family
		}
	}

	return families
}

func samePackage(advisoryPackage *osvschema.Package, component rangemerg.ComponentID) bool {
	if advisoryPackage.GetName() != component.Name {
		return false
	}

	if component.Purl != "" && advisoryPackage.GetPurl() != "" {
		return advisoryPackage.GetPurl() == component.Purl
	}

	return sameEcosystem(advisoryPackage.GetEcosystem(), component.Ecosystem)
}

// sameEcosystem treats an ecosystem with a qualifier, such as "Debian:12", as
// the same ecosystem as the unqualified "Debian" used by some advisories.
func sameEcosystem(a, b string) bool {
	prefix := func(ecosystem string) string {
		if prefix, _, ok := strings.Cut(ecosystem, ":"); ok {
			return prefix
		}

		return ecosystem
	}

	return prefix(a) == prefix(b)
}

func intervalsFromEvents(advisoryRange *osvschema.Range) []rangemerg.Interval {
	intervals := make([]rangemerg.Interval, 0)
	var current rangemerg.Interval
	hasLower := false

	for _, event := range advisoryRange.GetEvents() {
		switch {
		case event.GetIntroduced() != "":
			if hasLower {
				intervals = append(intervals, current)
			}

			current = rangemerg.Interval{
				Lower: rangemerg.Endpoint{Version: event.GetIntroduced(), Kind: rangemerg.EndpointInclusive},
				Upper: rangemerg.Endpoint{Kind: rangemerg.EndpointUnbounded},
			}
			hasLower = true
		case event.GetFixed() != "":
			current.Upper = rangemerg.Endpoint{Version: event.GetFixed(), Kind: rangemerg.EndpointExclusive}
			intervals = append(intervals, current)
			hasLower = false
		case event.GetLastAffected() != "":
			current.Upper = rangemerg.Endpoint{Version: event.GetLastAffected(), Kind: rangemerg.EndpointInclusive}
			intervals = append(intervals, current)
			hasLower = false
		}
	}

	if hasLower {
		intervals = append(intervals, current)
	}

	return intervals
}

func precisionOf(advisoryRange *osvschema.Range) rangemerg.Precision {
	hasIntroduced := false
	hasBoundary := false

	for _, event := range advisoryRange.GetEvents() {
		switch {
		case event.GetIntroduced() != "":
			hasIntroduced = true
		case event.GetFixed() != "", event.GetLastAffected() != "":
			hasBoundary = true
		}
	}

	switch {
	case advisoryRange.GetType() == osvschema.Range_SEMVER && hasIntroduced && hasBoundary:
		return rangemerg.PrecisionExact
	case hasIntroduced && hasBoundary:
		return rangemerg.PrecisionBounded
	default:
		return rangemerg.PrecisionOpen
	}
}

func advisorySource(vuln *osvschema.Vulnerability) string {
	for _, affected := range vuln.GetAffected() {
		if source := affected.GetDatabaseSpecific().GetFields()["source"]; source != nil {
			return source.GetStringValue()
		}
	}

	// Fall back to the ID prefix, which is the advisory origin for most OSV
	// records, for example GHSA-*, CVE-* and DLA-*.
	if prefix, _, ok := strings.Cut(vuln.GetId(), "-"); ok {
		return strings.ToLower(prefix)
	}

	return ""
}

func (r SourceRanks) rank(source string) int {
	if rank, ok := r[source]; ok {
		return rank
	}

	// Match distribution sources case-insensitively and on their prefix.
	for known, rank := range r {
		if strings.HasPrefix(strings.ToLower(source), known) {
			return rank
		}
	}

	return 0
}

// MergePackage is the convenience entry point for scan results: it extracts the
// hits of one package and merges them. The version orderer is typically lexical
// ordering; callers with a semantic version parser may pass their own.
func MergePackage(pkg models.PackageVulns, ranks SourceRanks, cmp rangemerg.VersionOrder) []rangemerg.MergedSet {
	if cmp == nil {
		cmp = rangemerg.LexicalOrder
	}

	if ranks == nil {
		ranks = DefaultSourceRanks
	}

	return rangemerg.Merge(HitsFromPackage(pkg, ranks), cmp)
}

// DedupAdvisories returns the advisory IDs of a merged set in deterministic
// order, with duplicates removed. Existing outputs that count one advisory per
// ID can use this to stay compatible with pre-merge reports.
func DedupAdvisories(set rangemerg.MergedSet) []string {
	ids := make([]string, 0, len(set.Members))
	seen := make(map[string]struct{}, len(set.Members))

	for _, hit := range set.Members {
		if _, ok := seen[hit.Advisory.ID]; ok {
			continue
		}

		seen[hit.Advisory.ID] = struct{}{}
		ids = append(ids, hit.Advisory.ID)
	}

	slices.Sort(ids)

	return ids
}
