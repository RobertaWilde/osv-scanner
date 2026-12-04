package rangemerg

import "strings"

// VersionOrder orders two version strings, returning a negative number when a
// sorts before b, zero when they are equal and a positive number otherwise.
// LexicalOrder is used when a caller has no semantic version parser.
type VersionOrder func(a, b string) int

// LexicalOrder orders versions by plain string comparison, which is a safe
// fallback for ecosystems whose version strings do not parse semantically.
func LexicalOrder(a, b string) int {
	return strings.Compare(a, b)
}

// Empty reports whether the interval can contain no version. An interval with
// an unbounded endpoint is never empty; a bounded interval is empty when its
// lower endpoint is above its upper endpoint, or equal to it while at least one
// side excludes that version.
func (in Interval) Empty(cmp VersionOrder) bool {
	if in.Lower.Kind == EndpointUnbounded || in.Upper.Kind == EndpointUnbounded {
		return false
	}

	switch cmp(in.Lower.Version, in.Upper.Version) {
	case 1:
		return true
	case 0:
		return in.Lower.Kind == EndpointExclusive || in.Upper.Kind == EndpointExclusive
	default:
		return false
	}
}

// lowerBefore reports whether the lower endpoint of in sorts before the lower
// endpoint of other, treating an unbounded endpoint as the smallest possible
// value and an exclusive endpoint as smaller than an inclusive one on the same
// version.
func (in Interval) lowerBefore(other Interval, cmp VersionOrder) bool {
	if in.Lower.Kind == EndpointUnbounded {
		return other.Lower.Kind != EndpointUnbounded
	}

	if other.Lower.Kind == EndpointUnbounded {
		return false
	}

	if c := cmp(in.Lower.Version, other.Lower.Version); c != 0 {
		return c < 0
	}

	// On the same version, the exclusive endpoint starts strictly earlier.
	return in.Lower.Kind == EndpointExclusive && other.Lower.Kind == EndpointInclusive
}

// Contains reports whether in covers every version that other covers.
func (in Interval) Contains(other Interval, cmp VersionOrder) bool {
	if !in.containsLower(other.Lower, cmp) {
		return false
	}

	return in.containsUpper(other.Upper, cmp)
}

func (in Interval) containsLower(lower Endpoint, cmp VersionOrder) bool {
	if in.Lower.Kind == EndpointUnbounded {
		return true
	}

	if lower.Kind == EndpointUnbounded {
		return false
	}

	switch cmp(in.Lower.Version, lower.Version) {
	case -1:
		return true
	case 1:
		return false
	default:
		// An inclusive lower bound contains an equal exclusive or inclusive one,
		// an exclusive lower bound only contains an equal exclusive one.
		return in.Lower.Kind == EndpointInclusive || lower.Kind == EndpointExclusive
	}
}

func (in Interval) containsUpper(upper Endpoint, cmp VersionOrder) bool {
	if in.Upper.Kind == EndpointUnbounded {
		return true
	}

	if upper.Kind == EndpointUnbounded {
		return false
	}

	switch cmp(in.Upper.Version, upper.Version) {
	case 1:
		return true
	case -1:
		return false
	default:
		// An inclusive upper bound contains an equal exclusive or inclusive one,
		// an exclusive upper bound only contains an equal exclusive one.
		return in.Upper.Kind == EndpointInclusive || upper.Kind == EndpointExclusive
	}
}

// Overlaps reports whether the two intervals share at least one version.
func (in Interval) Overlaps(other Interval, cmp VersionOrder) bool {
	return !in.strictlyBefore(other, cmp) && !other.strictlyBefore(in, cmp)
}

// strictlyBefore reports whether every version of in sorts before every
// version of other, without the two touching.
func (in Interval) strictlyBefore(other Interval, cmp VersionOrder) bool {
	if in.Upper.Kind == EndpointUnbounded || other.Lower.Kind == EndpointUnbounded {
		return false
	}

	c := cmp(in.Upper.Version, other.Lower.Version)
	if c < 0 {
		return true
	}

	if c > 0 {
		return false
	}

	// The endpoints coincide on version v: in stays strictly before other
	// unless both sides include v, in which case they share v and overlap.
	return !(in.Upper.Kind == EndpointInclusive && other.Lower.Kind == EndpointInclusive)
}

// AdjacentTo reports whether the intervals do not overlap but touch without a
// gap, which happens when an upper endpoint coincides with a lower endpoint
// and exactly one side includes the shared version.
func (in Interval) AdjacentTo(other Interval, cmp VersionOrder) bool {
	return in.adjacentUpperLower(other, cmp) || other.adjacentUpperLower(in, cmp)
}

func (in Interval) adjacentUpperLower(other Interval, cmp VersionOrder) bool {
	if in.Upper.Kind == EndpointUnbounded || other.Lower.Kind == EndpointUnbounded {
		return false
	}

	if cmp(in.Upper.Version, other.Lower.Version) != 0 {
		return false
	}

	if in.Overlaps(other, cmp) {
		return false
	}

	// With coinciding endpoints and no overlap, the intervals touch without a
	// gap when exactly one side includes the shared version. Two exclusive
	// endpoints leave the shared version uncovered, which is a real gap.
	return in.Upper.Kind == EndpointInclusive || other.Lower.Kind == EndpointInclusive
}

// Union returns the smallest interval covering both in and other. The caller
// is expected to have checked Overlaps or AdjacentTo first.
func (in Interval) Union(other Interval, cmp VersionOrder) Interval {
	return Interval{
		Lower: minEndpoint(in.Lower, other.Lower, true, cmp),
		Upper: minEndpoint(in.Upper, other.Upper, false, cmp),
	}
}

// minEndpoint picks the smaller endpoint when lower is true and the larger
// endpoint otherwise, treating an unbounded endpoint as the extreme value and
// preserving the kind of the endpoint chosen.
func minEndpoint(a, b Endpoint, lower bool, cmp VersionOrder) Endpoint {
	if a.Kind == EndpointUnbounded {
		return a
	}

	if b.Kind == EndpointUnbounded {
		return b
	}

	c := cmp(a.Version, b.Version)
	if c == 0 {
		// On the same version keep the endpoint that reaches further: inclusive
		// for a lower bound and inclusive for an upper bound both reach further,
		// so an inclusive endpoint always wins.
		if a.Kind == EndpointInclusive {
			return a
		}

		return b
	}

	aFirst := c < 0
	if !lower {
		aFirst = !aFirst
	}

	if aFirst {
		return a
	}

	return b
}
