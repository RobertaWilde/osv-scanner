package rangemerg

import (
	"slices"
	"strings"
)

func compareStrings(a, b string) int {
	return strings.Compare(a, b)
}

func compareInts(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// firstNonZero returns the first argument that is not zero, or zero. It keeps
// the package buildable on older Go toolchains that lack cmp.Or.
func firstNonZero(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}

	return 0
}

// sortSetKeys orders sets deterministically by component identity then
// advisory family, so callers get stable output without having to sort it
// themselves.
func sortSetKeys(keys []setKey) {
	slices.SortFunc(keys, func(a, b setKey) int {
		return firstNonZero(
			compareStrings(a.component.Ecosystem, b.component.Ecosystem),
			compareStrings(a.component.Name, b.component.Name),
			compareStrings(a.component.Purl, b.component.Purl),
			compareStrings(a.family, b.family),
		)
	})
}

// sortHits orders members by advisory reference and then interval so
// provenance is reproducible across runs and inputs.
func sortHits(hits []Hit) {
	slices.SortFunc(hits, func(a, b Hit) int {
		if c := compareAdvisory(a.Advisory, b.Advisory); c != 0 {
			return c
		}

		return compareInterval(a.Interval, b.Interval)
	})
}

// compareAdvisory gives advisory references a total order.
func compareAdvisory(a, b AdvisoryRef) int {
	return firstNonZero(
		compareStrings(a.ID, b.ID),
		compareStrings(a.Source, b.Source),
		compareInts(a.RangeIndex, b.RangeIndex),
		compareInts(a.EventIndex, b.EventIndex),
	)
}

// compareInterval gives intervals a total order, using endpoint versions and
// kinds, with unbounded endpoints sorting first on the lower side and last on
// the upper side.
func compareInterval(a, b Interval) int {
	if c := compareLower(a.Lower, b.Lower); c != 0 {
		return c
	}

	return compareUpper(a.Upper, b.Upper)
}

func compareLower(a, b Endpoint) int {
	if c := compareEndpoint(a, b); c != 0 {
		return c
	}

	if a.Kind == EndpointUnbounded {
		return 0
	}

	return compareInts(endpointOrder(a.Kind), endpointOrder(b.Kind))
}

func compareUpper(a, b Endpoint) int {
	if a.Kind == EndpointUnbounded || b.Kind == EndpointUnbounded {
		switch {
		case a.Kind == EndpointUnbounded && b.Kind == EndpointUnbounded:
			return 0
		case a.Kind == EndpointUnbounded:
			return 1
		default:
			return -1
		}
	}

	if c := compareStrings(a.Version, b.Version); c != 0 {
		return c
	}

	return compareInts(endpointOrder(a.Kind), endpointOrder(b.Kind))
}

func compareEndpoint(a, b Endpoint) int {
	switch {
	case a.Kind == EndpointUnbounded && b.Kind == EndpointUnbounded:
		return 0
	case a.Kind == EndpointUnbounded:
		return -1
	case b.Kind == EndpointUnbounded:
		return 1
	default:
		return compareStrings(a.Version, b.Version)
	}
}

// endpointOrder makes an exclusive endpoint sort before an inclusive one on the
// same version, matching the convention used by lowerBefore.
func endpointOrder(kind EndpointKind) int {
	if kind == EndpointExclusive {
		return 0
	}

	return 1
}

// sortProvenance orders provenance entries the same way members are ordered,
// with empty intervals listed after non-empty ones on the same advisory.
func sortProvenance(entries []Provenance) {
	slices.SortFunc(entries, func(a, b Provenance) int {
		if c := compareAdvisory(a.Advisory, b.Advisory); c != 0 {
			return c
		}

		if c := compareInterval(a.Interval, b.Interval); c != 0 {
			return c
		}

		return compareInts(boolOrder(a.Empty), boolOrder(b.Empty))
	})
}

func boolOrder(v bool) int {
	if v {
		return 1
	}

	return 0
}
