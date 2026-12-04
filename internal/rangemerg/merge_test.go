package rangemerg

import (
	"fmt"
	"testing"
)

var testComponent = ComponentID{Ecosystem: "npm", Name: "left-pad", Purl: "pkg:npm/left-pad"}

func hit(id, family string, rank int, precision Precision, in Interval) Hit {
	return Hit{
		Component: testComponent,
		Advisory: AdvisoryRef{
			ID:         id,
			Source:     id,
			RangeIndex: 0,
			EventIndex: 0,
		},
		Family:     family,
		Interval:   in,
		SourceRank: rank,
		Precision:  precision,
	}
}

func TestMergeGroupsByComponentAndFamily(t *testing.T) {
	t.Parallel()

	other := ComponentID{Ecosystem: "npm", Name: "right-pad"}
	hits := []Hit{
		hit("CVE-1", "CVE-1", 10, PrecisionBounded, Interval{
			Lower: bounded("1.0.0", EndpointInclusive),
			Upper: bounded("2.0.0", EndpointExclusive),
		}),
		hit("GHSA-1", "CVE-1", 30, PrecisionBounded, Interval{
			Lower: bounded("1.5.0", EndpointInclusive),
			Upper: bounded("2.5.0", EndpointExclusive),
		}),
		{
			Component: other,
			Advisory:  AdvisoryRef{ID: "CVE-2"},
			Family:    "CVE-2",
			Interval: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: unbounded(),
			},
		},
	}

	got := Merge(hits, LexicalOrder)
	if len(got) != 2 {
		t.Fatalf("got %d merged sets, want 2", len(got))
	}

	merged := got[0]
	if merged.Component != testComponent || merged.Family != "CVE-1" {
		t.Fatalf("unexpected first set: %+v", merged)
	}

	if got[1].Component != other || got[1].Family != "CVE-2" {
		t.Fatalf("unexpected second set: %+v", got[1])
	}

	if len(merged.Members) != 2 {
		t.Fatalf("got %d members, want 2", len(merged.Members))
	}

	wantRange := Interval{
		Lower: bounded("1.0.0", EndpointInclusive),
		Upper: bounded("2.5.0", EndpointExclusive),
	}
	if len(merged.Ranges) != 1 || merged.Ranges[0] != wantRange {
		t.Fatalf("ranges = %+v, want single %+v", merged.Ranges, wantRange)
	}

	if merged.Primary.Advisory.ID != "GHSA-1" {
		t.Fatalf("primary = %q, want GHSA-1 from higher source rank", merged.Primary.Advisory.ID)
	}
}

func TestMergeBoundaryCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		hits       []Interval
		wantRanges []Interval
	}{
		{
			name: "adjacent intervals coalesce",
			hits: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointExclusive)},
				{Lower: bounded("2.0.0", EndpointInclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
			wantRanges: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
		},
		{
			name: "contained interval collapses into container",
			hits: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("4.0.0", EndpointExclusive)},
				{Lower: bounded("2.0.0", EndpointInclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
			wantRanges: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("4.0.0", EndpointExclusive)},
			},
		},
		{
			name: "endpoint coincidence on inclusive ranges coalesces",
			hits: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointInclusive)},
				{Lower: bounded("2.0.0", EndpointInclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
			wantRanges: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
		},
		{
			name: "mutually exclusive shared endpoint stays separate",
			hits: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointExclusive)},
				{Lower: bounded("2.0.0", EndpointExclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
			wantRanges: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointExclusive)},
				{Lower: bounded("2.0.0", EndpointExclusive), Upper: bounded("3.0.0", EndpointExclusive)},
			},
		},
		{
			name: "empty interval is dropped from ranges but retained as provenance",
			hits: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointExclusive)},
				{Lower: bounded("5.0.0", EndpointExclusive), Upper: bounded("5.0.0", EndpointExclusive)},
			},
			wantRanges: []Interval{
				{Lower: bounded("1.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointExclusive)},
			},
		},
		{
			name: "all empty intervals produce no ranges",
			hits: []Interval{
				{Lower: bounded("3.0.0", EndpointInclusive), Upper: bounded("2.0.0", EndpointInclusive)},
				{Lower: bounded("9.0.0", EndpointExclusive), Upper: bounded("9.0.0", EndpointInclusive)},
			},
			wantRanges: []Interval{},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hits := make([]Hit, 0, len(tt.hits))
			for i, in := range tt.hits {
				hits = append(hits, hit(fmt.Sprintf("CVE-%d", i), "FAMILY", 10, PrecisionBounded, in))
			}

			got := Merge(hits, LexicalOrder)
			if len(got) != 1 {
				t.Fatalf("got %d sets, want 1", len(got))
			}

			if len(got[0].Ranges) != len(tt.wantRanges) {
				t.Fatalf("ranges = %+v, want %+v", got[0].Ranges, tt.wantRanges)
			}

			for i, want := range tt.wantRanges {
				if got[0].Ranges[i] != want {
					t.Fatalf("range %d = %+v, want %+v", i, got[0].Ranges[i], want)
				}
			}

			if len(got[0].Members) != len(tt.hits) {
				t.Fatalf("members = %d, want %d so provenance is preserved", len(got[0].Members), len(tt.hits))
			}
		})
	}
}

func TestMergePriorityPrefersSourceThenPrecision(t *testing.T) {
	t.Parallel()

	hits := []Hit{
		hit("LOW-RANK", "FAMILY", 10, PrecisionExact, Interval{
			Lower: bounded("1.0.0", EndpointInclusive),
			Upper: bounded("2.0.0", EndpointExclusive),
		}),
		hit("HIGH-RANK", "FAMILY", 40, PrecisionOpen, Interval{
			Lower: bounded("1.0.0", EndpointInclusive),
			Upper: bounded("2.0.0", EndpointExclusive),
		}),
		hit("HIGH-PRECISION", "FAMILY", 40, PrecisionExact, Interval{
			Lower: bounded("1.0.0", EndpointInclusive),
			Upper: bounded("2.0.0", EndpointExclusive),
		}),
	}

	got := Merge(hits, LexicalOrder)
	if got[0].Primary.Advisory.ID != "HIGH-PRECISION" {
		t.Fatalf("primary = %q, want HIGH-PRECISION", got[0].Primary.Advisory.ID)
	}

	// Remove the exact hit; source rank should now beat the lower-ranked exact range.
	got = Merge(hits[:2], LexicalOrder)
	if got[0].Primary.Advisory.ID != "HIGH-RANK" {
		t.Fatalf("primary = %q, want HIGH-RANK", got[0].Primary.Advisory.ID)
	}
}

func TestProvenanceMarksEmptyIntervals(t *testing.T) {
	t.Parallel()

	hits := []Hit{
		hit("VALID", "FAMILY", 10, PrecisionBounded, Interval{
			Lower: bounded("1.0.0", EndpointInclusive),
			Upper: bounded("2.0.0", EndpointExclusive),
		}),
		hit("EMPTY", "FAMILY", 10, PrecisionBounded, Interval{
			Lower: bounded("9.0.0", EndpointExclusive),
			Upper: bounded("9.0.0", EndpointExclusive),
		}),
	}

	got := Merge(hits, LexicalOrder)[0]
	provenance := got.Provenance(LexicalOrder)
	if len(provenance) != 2 {
		t.Fatalf("provenance length = %d, want 2", len(provenance))
	}

	emptyCount := 0
	for _, entry := range provenance {
		if entry.Empty {
			emptyCount++
			if entry.Advisory.ID != "EMPTY" {
				t.Fatalf("unexpected empty provenance entry %q", entry.Advisory.ID)
			}
		}
	}

	if emptyCount != 1 {
		t.Fatalf("empty provenance entries = %d, want 1", emptyCount)
	}
}

func TestMergeIsDeterministic(t *testing.T) {
	t.Parallel()

	hits := []Hit{
		hit("B", "FAMILY", 10, PrecisionBounded, Interval{
			Lower: bounded("3.0.0", EndpointInclusive),
			Upper: bounded("4.0.0", EndpointExclusive),
		}),
		hit("A", "FAMILY", 10, PrecisionBounded, Interval{
			Lower: bounded("1.0.0", EndpointInclusive),
			Upper: bounded("2.0.0", EndpointExclusive),
		}),
	}

	first := Merge(hits, LexicalOrder)
	second := Merge([]Hit{hits[1], hits[0]}, LexicalOrder)

	if len(first) != len(second) || len(first[0].Ranges) != len(second[0].Ranges) {
		t.Fatalf("merge output shape differs: %+v vs %+v", first, second)
	}

	for i := range first[0].Ranges {
		if first[0].Ranges[i] != second[0].Ranges[i] {
			t.Fatalf("range order differs: %+v vs %+v", first[0].Ranges, second[0].Ranges)
		}
	}

	if first[0].Members[0].Advisory.ID != second[0].Members[0].Advisory.ID {
		t.Fatalf("member order differs: %+v vs %+v", first[0].Members, second[0].Members)
	}
}

func BenchmarkMerge100k(b *testing.B) {
	const candidates = 100_000

	hits := make([]Hit, candidates)
	for i := range hits {
		minor := i % 10
		hits[i] = hit(
			fmt.Sprintf("CVE-%d", i%500),
			fmt.Sprintf("FAMILY-%d", i%1000),
			(i%5)*10,
			Precision(i%4),
			Interval{
				Lower: bounded(fmt.Sprintf("1.%d.0", minor), EndpointInclusive),
				Upper: bounded(fmt.Sprintf("1.%d.5", minor), EndpointExclusive),
			},
		)
	}

	b.ReportAllocs()
	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		got := Merge(hits, LexicalOrder)
		if len(got) == 0 {
			b.Fatal("expected merged sets")
		}
	}
}
