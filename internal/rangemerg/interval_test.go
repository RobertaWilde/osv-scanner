package rangemerg

import "testing"

func bounded(v string, kind EndpointKind) Endpoint {
	return Endpoint{Version: v, Kind: kind}
}

func unbounded() Endpoint {
	return Endpoint{Kind: EndpointUnbounded}
}

func TestIntervalEmpty(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   Interval
		want bool
	}{
		{
			name: "fully unbounded is not empty",
			in:   Interval{Lower: unbounded(), Upper: unbounded()},
			want: false,
		},
		{
			name: "half open single version is not empty",
			in: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: unbounded(),
			},
			want: false,
		},
		{
			name: "inclusive same endpoints is not empty",
			in: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("1.0.0", EndpointInclusive),
			},
			want: false,
		},
		{
			name: "exclusive same endpoints is empty",
			in: Interval{
				Lower: bounded("1.0.0", EndpointExclusive),
				Upper: bounded("1.0.0", EndpointExclusive),
			},
			want: true,
		},
		{
			name: "exclusive lower equal inclusive upper is empty",
			in: Interval{
				Lower: bounded("1.0.0", EndpointExclusive),
				Upper: bounded("1.0.0", EndpointInclusive),
			},
			want: true,
		},
		{
			name: "inclusive lower equal exclusive upper is empty",
			in: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("1.0.0", EndpointExclusive),
			},
			want: true,
		},
		{
			name: "lower above upper is empty",
			in: Interval{
				Lower: bounded("2.0.0", EndpointInclusive),
				Upper: bounded("1.0.0", EndpointInclusive),
			},
			want: true,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.in.Empty(LexicalOrder); got != tt.want {
				t.Fatalf("Empty() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIntervalContains(t *testing.T) {
	t.Parallel()

	outer := Interval{
		Lower: bounded("1.0.0", EndpointInclusive),
		Upper: bounded("3.0.0", EndpointExclusive),
	}

	tests := []struct {
		name  string
		inner Interval
		want  bool
	}{
		{
			name: "strictly inside",
			inner: Interval{
				Lower: bounded("1.5.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointInclusive),
			},
			want: true,
		},
		{
			name: "same endpoints",
			inner: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("3.0.0", EndpointExclusive),
			},
			want: true,
		},
		{
			name: "equal lower but inner includes a version outer excludes",
			inner: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("3.0.0", EndpointInclusive),
			},
			want: false,
		},
		{
			name: "inner extends below outer",
			inner: Interval{
				Lower: bounded("0.9.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointInclusive),
			},
			want: false,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := outer.Contains(tt.inner, LexicalOrder); got != tt.want {
				t.Fatalf("Contains() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIntervalOverlapsAndAdjacent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		left, right  Interval
		wantOverlap  bool
		wantAdjacent bool
	}{
		{
			name: "overlapping intervals",
			left: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointExclusive),
			},
			right: Interval{
				Lower: bounded("1.5.0", EndpointInclusive),
				Upper: bounded("3.0.0", EndpointExclusive),
			},
			wantOverlap:  true,
			wantAdjacent: false,
		},
		{
			name: "inclusive upper then exclusive lower on shared version are adjacent without overlap",
			left: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointInclusive),
			},
			right: Interval{
				Lower: bounded("2.0.0", EndpointExclusive),
				Upper: bounded("3.0.0", EndpointExclusive),
			},
			wantOverlap:  false,
			wantAdjacent: true,
		},
		{
			name: "exclusive upper then inclusive lower on shared version are adjacent without overlap",
			left: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointExclusive),
			},
			right: Interval{
				Lower: bounded("2.0.0", EndpointInclusive),
				Upper: bounded("3.0.0", EndpointExclusive),
			},
			wantOverlap:  false,
			wantAdjacent: true,
		},
		{
			name: "both exclusive on shared version stay disjoint with a gap",
			left: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointExclusive),
			},
			right: Interval{
				Lower: bounded("2.0.0", EndpointExclusive),
				Upper: bounded("3.0.0", EndpointExclusive),
			},
			wantOverlap:  false,
			wantAdjacent: false,
		},
		{
			name: "separated intervals",
			left: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointExclusive),
			},
			right: Interval{
				Lower: bounded("3.0.0", EndpointInclusive),
				Upper: bounded("4.0.0", EndpointExclusive),
			},
			wantOverlap:  false,
			wantAdjacent: false,
		},
		{
			name: "endpoint coincidence on inclusive ranges overlaps",
			left: Interval{
				Lower: bounded("1.0.0", EndpointInclusive),
				Upper: bounded("2.0.0", EndpointInclusive),
			},
			right: Interval{
				Lower: bounded("2.0.0", EndpointInclusive),
				Upper: bounded("3.0.0", EndpointInclusive),
			},
			wantOverlap:  true,
			wantAdjacent: false,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.left.Overlaps(tt.right, LexicalOrder); got != tt.wantOverlap {
				t.Fatalf("Overlaps() = %v, want %v", got, tt.wantOverlap)
			}

			if got := tt.left.AdjacentTo(tt.right, LexicalOrder); got != tt.wantAdjacent {
				t.Fatalf("AdjacentTo() = %v, want %v", got, tt.wantAdjacent)
			}
		})
	}
}

func TestIntervalUnion(t *testing.T) {
	t.Parallel()

	left := Interval{
		Lower: bounded("1.0.0", EndpointInclusive),
		Upper: bounded("2.0.0", EndpointExclusive),
	}
	right := Interval{
		Lower: bounded("2.0.0", EndpointInclusive),
		Upper: bounded("3.0.0", EndpointInclusive),
	}

	got := left.Union(right, LexicalOrder)
	want := Interval{
		Lower: bounded("1.0.0", EndpointInclusive),
		Upper: bounded("3.0.0", EndpointInclusive),
	}

	if got != want {
		t.Fatalf("Union() = %+v, want %+v", got, want)
	}
}
