// Package rangemerg merges vulnerability hits that refer to the same
// component and the same advisory family but were reported from more than one
// advisory range, so that one matched component is reported once instead of
// once per matching range.
//
// The package only depends on the standard library, which keeps the merge
// logic testable in isolation and independent of the OSV schema bindings.
package rangemerg

// EndpointKind describes how an interval endpoint value is interpreted.
type EndpointKind uint8

const (
	// EndpointUnbounded means the endpoint does not constrain the interval.
	EndpointUnbounded EndpointKind = iota
	// EndpointExclusive means the endpoint version is not part of the interval.
	EndpointExclusive
	// EndpointInclusive means the endpoint version is part of the interval.
	EndpointInclusive
)

// Precision describes how precisely an advisory range pins down the affected
// versions. Higher values are more precise and therefore win priority.
type Precision uint8

const (
	// PrecisionUnknown is used when the source does not state a range type.
	PrecisionUnknown Precision = iota
	// PrecisionOpen means the range only states that everything after some
	// version is affected, with no fixed or last-affected version.
	PrecisionOpen
	// PrecisionBounded means the range states both an introduction and a fix or
	// last-affected version.
	PrecisionBounded
	// PrecisionExact means the range pins affected versions to exact versions.
	PrecisionExact
)

// Endpoint is one side of a matched advisory interval.
type Endpoint struct {
	// Version is empty when Kind is EndpointUnbounded.
	Version string
	Kind    EndpointKind
}

// Hit is a single match between a component and one advisory range.
type Hit struct {
	// Component identifies the component the range matched against.
	Component ComponentID
	// Advisory identifies the advisory record and range within it.
	Advisory AdvisoryRef
	// Family is the advisory family the record belongs to, such as the
	// upstream identifier shared by a set of aliased advisories.
	Family string
	// Interval is the matched portion of the advisory range. An interval with
	// two unbounded endpoints, or whose lower endpoint is not below its upper
	// endpoint, is treated as empty and reported but never merged.
	Interval Interval
	// SourceRank ranks advisory origins, for example upstream advisories above
	// redistributed ones; higher is preferred.
	SourceRank int
	// Precision states how precisely the advisory range pins versions.
	Precision Precision
}

// ComponentID identifies the component a hit belongs to.
type ComponentID struct {
	Ecosystem string
	Name      string
	// Purl is optional and only used when Name and Ecosystem do not identify
	// the component on their own.
	Purl string
}

// AdvisoryRef points at the advisory record and range that produced a hit.
type AdvisoryRef struct {
	// ID is the advisory identifier, for example a CVE or OSV ID.
	ID string
	// Source is the advisory database or origin, for example "osv.dev" or the
	// name of a Linux distribution security tracker.
	Source string
	// RangeIndex identifies the range within the advisory record.
	RangeIndex int
	// EventIndex identifies the matched event or segment within the range.
	EventIndex int
}

// Interval is a half-open or closed interval of versions, represented by its
// lower and upper endpoints.
type Interval struct {
	Lower Endpoint
	Upper Endpoint
}

// MergedSet is the result of merging every hit of one component and advisory
// family into one interval set.
type MergedSet struct {
	// Component is the component every hit in the set matched.
	Component ComponentID
	// Family is the advisory family the hits belong to.
	Family string
	// Ranges is the union of the matched intervals, stored as the smallest
	// possible number of non-overlapping, sorted, non-empty intervals.
	Ranges []Interval
	// Primary is the highest-priority hit the set was derived from. Callers
	// that need a single advisory to represent the set should use this one.
	Primary Hit
	// Members keeps every input hit that contributed to the set, including hits
	// whose interval was empty. It is the provenance of the merge result.
	Members []Hit
	// emptyHits records which advisory references contributed an empty
	// interval, keyed by AdvisoryRef so provenance stays lookup-free.
	emptyHits map[AdvisoryRef]bool
}

// Provenance is a traceability entry recording which advisory and range an
// interval of a merged set came from.
type Provenance struct {
	// Advisory is the record and range that produced the original hit.
	Advisory AdvisoryRef
	// SourceRank and Precision are the priority inputs used for the merge.
	SourceRank int
	Precision  Precision
	// Interval is the interval the advisory range contributed.
	Interval Interval
	// Empty reports whether the contributed interval was empty.
	Empty bool
}

// Provenance returns the provenance of every hit that contributed to the set,
// ordered deterministically by advisory reference and interval. The version
// orderer decides whether an interval is empty; pass the same orderer used for
// the merge.
func (m MergedSet) Provenance(cmp VersionOrder) []Provenance {
	out := make([]Provenance, 0, len(m.Members))
	for _, hit := range m.Members {
		empty := m.emptyHits[hit.Advisory]
		if m.emptyHits == nil {
			empty = hit.Interval.Empty(cmp)
		}

		out = append(out, Provenance{
			Advisory:   hit.Advisory,
			SourceRank: hit.SourceRank,
			Precision:  hit.Precision,
			Interval:   hit.Interval,
			Empty:      empty,
		})
	}

	sortProvenance(out)

	return out
}
