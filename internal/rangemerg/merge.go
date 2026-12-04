package rangemerg

import "slices"

// setKey identifies the collection of hits that must be merged together: one
// component identity plus one advisory family.
type setKey struct {
	component ComponentID
	family    string
}

// Merge groups hits by component identity and advisory family, then merges each
// group's intervals into the smallest possible set of non-overlapping
// intervals. Hits with empty intervals are kept in the set's provenance but do
// not contribute to its ranges.
//
// The result order, and the order of Ranges and Members within every set, is
// deterministic. cmp orders version strings; pass LexicalOrder when no
// semantic version parser is available.
func Merge(hits []Hit, cmp VersionOrder) []MergedSet {
	groups := make(map[setKey][]int, len(hits))
	keys := make([]setKey, 0, len(hits))

	for i := range hits {
		key := setKey{component: hits[i].Component, family: hits[i].Family}
		if _, ok := groups[key]; !ok {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], i)
	}

	sortSetKeys(keys)

	sets := make([]MergedSet, 0, len(keys))
	for _, key := range keys {
		indices := groups[key]
		members := make([]Hit, 0, len(indices))
		intervals := make([]Interval, 0, len(indices))
		emptyHits := make(map[AdvisoryRef]bool)

		for _, idx := range indices {
			hit := hits[idx]
			members = append(members, hit)
			if hit.Interval.Empty(cmp) {
				emptyHits[hit.Advisory] = true
			} else {
				intervals = append(intervals, hit.Interval)
			}
		}

		sortHits(members)

		set := MergedSet{
			Component: key.component,
			Family:    key.family,
			Ranges:    unionIntervals(intervals, cmp),
			Members:   members,
			emptyHits: emptyHits,
		}

		if primary, ok := primaryHit(members); ok {
			set.Primary = primary
		}

		sets = append(sets, set)
	}

	return sets
}

// unionIntervals returns the union of non-empty intervals as the smallest
// possible number of non-overlapping, sorted intervals. Overlapping intervals
// and intervals that merely touch without a gap are coalesced.
func unionIntervals(intervals []Interval, cmp VersionOrder) []Interval {
	if len(intervals) == 0 {
		return []Interval{}
	}

	slices.SortFunc(intervals, func(a, b Interval) int {
		if a.lowerBefore(b, cmp) {
			return -1
		}

		if b.lowerBefore(a, cmp) {
			return 1
		}

		return 0
	})

	merged := make([]Interval, 0, len(intervals))
	current := intervals[0]

	for _, next := range intervals[1:] {
		if current.Overlaps(next, cmp) || current.AdjacentTo(next, cmp) {
			current = current.Union(next, cmp)

			continue
		}

		merged = append(merged, current)
		current = next
	}

	merged = append(merged, current)

	return merged
}

// primaryHit returns the highest-priority hit, preferring advisory source rank,
// then range precision, then the most specific interval, and finally the
// lexicographically smallest advisory reference so the choice is stable.
func primaryHit(members []Hit) (Hit, bool) {
	if len(members) == 0 {
		return Hit{}, false
	}

	primary := members[0]
	for _, hit := range members[1:] {
		if higherPriority(hit, primary) {
			primary = hit
		}
	}

	return primary, true
}

// higherPriority reports whether a should be chosen over b.
func higherPriority(a, b Hit) bool {
	if a.SourceRank != b.SourceRank {
		return a.SourceRank > b.SourceRank
	}

	if a.Precision != b.Precision {
		return a.Precision > b.Precision
	}

	if c := specificity(a.Interval, b.Interval); c != 0 {
		return c > 0
	}

	return compareAdvisory(a.Advisory, b.Advisory) < 0
}

// specificity returns a positive number when a is more specific than b. Every
// bounded endpoint narrows the set of versions an interval can match, so the
// interval with more bounded endpoints wins; an inclusive endpoint narrows the
// boundary further and is preferred over an exclusive one.
func specificity(a, b Interval) int {
	if c := boundedEndpoints(a) - boundedEndpoints(b); c != 0 {
		return c
	}

	return inclusiveEndpoints(a) - inclusiveEndpoints(b)
}

func boundedEndpoints(in Interval) int {
	count := 0
	if in.Lower.Kind != EndpointUnbounded {
		count++
	}

	if in.Upper.Kind != EndpointUnbounded {
		count++
	}

	return count
}

func inclusiveEndpoints(in Interval) int {
	count := 0
	if in.Lower.Kind == EndpointInclusive {
		count++
	}

	if in.Upper.Kind == EndpointInclusive {
		count++
	}

	return count
}
