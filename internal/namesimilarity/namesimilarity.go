// Package namesimilarity detects package names that may be impersonating
// another package in the same ecosystem.
package namesimilarity

import (
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/osv-scanner/v2/pkg/models"
)

// Package is the subset of scan metadata needed for package name analysis.
type Package struct {
	Name      string
	Ecosystem string
	Source    string
}

type entry struct {
	pkg            Package
	skeleton       string
	runes          []rune
	rawNamespace   string
	namespace      string
	namespaceRunes []rune
	localName      string
	hasNamespace   bool
}

type detector struct {
	entries []entry
	buckets map[uint64][]int
}

const (
	familyEdit      byte = 1
	familyHomoglyph byte = 2
	familyNamespace byte = 3
)

const (
	fnvOffset uint64 = 14695981039346656037
	fnvPrime  uint64 = 1099511628211
)

const (
	qgramSize               = 3
	qgramBucketCount        = 2
	qgramMinRunes           = 6
	maxBucketScan           = 64
	maxCandidatesPerPackage = 3
)

// Detect returns suspicious package name pairs. Names are compared only within
// the same ecosystem, and duplicate names are collapsed so that the same
// package found in multiple sources is not compared with itself.
func Detect(packages []Package) []models.SuspiciousPackage {
	entries := dedupe(packages)
	if len(entries) < 2 {
		return nil
	}

	d := detector{
		entries: entries,
		buckets: make(map[uint64][]int, len(entries)*2),
	}
	d.buildIndex()

	collector := candidateCollector{
		seen: make(map[int]struct{}, maxCandidatesPerPackage*2),
	}
	var findings []models.SuspiciousPackage
	for i := range d.entries {
		clear(collector.seen)
		collector.findings = collector.findings[:0]
		collector.full = false
		d.findCandidates(i, &collector)
		findings = append(findings, collector.findings...)
	}

	return sortedFindings(findings)
}

type candidateCollector struct {
	seen     map[int]struct{}
	findings []models.SuspiciousPackage
	full     bool
}

func dedupe(packages []Package) []entry {
	seen := make(map[string]struct{}, len(packages))
	entries := make([]entry, 0, len(packages))

	for _, pkg := range packages {
		if pkg.Name == "" {
			continue
		}

		key := pkg.Ecosystem + "\x00" + identityName(pkg.Ecosystem, pkg.Name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}

		namespace, localName, hasNamespace := splitNamespace(pkg.Ecosystem, pkg.Name)
		namespaceSkeleton := skeleton(namespace)
		entries = append(entries, entry{
			pkg:            pkg,
			skeleton:       skeleton(pkg.Name),
			runes:          []rune(pkg.Name),
			rawNamespace:   namespace,
			namespace:      namespaceSkeleton,
			namespaceRunes: []rune(namespaceSkeleton),
			localName:      skeleton(localName),
			hasNamespace:   hasNamespace,
		})
	}

	slices.SortFunc(entries, func(a, b entry) int {
		return strings.Compare(
			a.pkg.Ecosystem+"\x00"+a.pkg.Name,
			b.pkg.Ecosystem+"\x00"+b.pkg.Name,
		)
	})

	return entries
}

func (d *detector) buildIndex() {
	for i, e := range d.entries {
		d.indexEdit(i, e)
		d.add(familyBucket(familyHomoglyph, e.pkg.Ecosystem, e.skeleton), i)

		if !e.hasNamespace {
			continue
		}
		d.indexNamespace(i, e)
	}
}

func (d *detector) indexNamespace(index int, e entry) {
	if len(e.namespaceRunes) >= qgramMinRunes {
		for _, bucket := range namespaceQgramBuckets(e) {
			d.add(bucket, index)
		}
		if len(e.namespaceRunes) == qgramMinRunes {
			d.indexNamespaceDeletions(index, e)
		}

		return
	}

	d.indexNamespaceDeletions(index, e)
}

func (d *detector) indexNamespaceDeletions(index int, e entry) {
	for pos := range e.namespace {
		d.add(namespaceBucketDelete(e.pkg.Ecosystem, e.localName, e.namespace, pos), index)
	}
	d.add(namespaceBucket(e.pkg.Ecosystem, e.localName, e.namespace), index)
}

func (d *detector) indexEdit(index int, e entry) {
	if len(e.runes) >= qgramMinRunes {
		for _, bucket := range editQgramBuckets(e) {
			d.add(bucket, index)
		}
		if len(e.runes) == qgramMinRunes {
			d.indexEditDeletions(index, e)
		}

		return
	}

	d.indexEditDeletions(index, e)
}

func (d *detector) indexEditDeletions(index int, e entry) {
	for pos := range e.pkg.Name {
		d.add(familyBucketDelete(familyEdit, e.pkg.Ecosystem, e.pkg.Name, pos), index)
	}
	d.add(familyBucket(familyEdit, e.pkg.Ecosystem, e.pkg.Name), index)
}

func (d *detector) add(bucket uint64, index int) {
	d.buckets[bucket] = append(d.buckets[bucket], index)
}

func (d *detector) findCandidates(index int, collector *candidateCollector) {
	e := d.entries[index]

	if len(e.runes) >= qgramMinRunes {
		for _, bucket := range editQgramBuckets(e) {
			d.checkBucket(index, bucket, collector)
		}
		if len(e.runes) == qgramMinRunes {
			d.findEditDeletionCandidates(index, e, collector)
		}
	} else {
		d.findEditDeletionCandidates(index, e, collector)
	}
	d.checkBucket(index, familyBucket(familyHomoglyph, e.pkg.Ecosystem, e.skeleton), collector)

	if !e.hasNamespace {
		return
	}
	d.findNamespaceCandidates(index, e, collector)
}

func (d *detector) findNamespaceCandidates(index int, e entry, collector *candidateCollector) {
	if len(e.namespaceRunes) >= qgramMinRunes {
		for _, bucket := range namespaceQgramBuckets(e) {
			d.checkBucket(index, bucket, collector)
		}
		if len(e.namespaceRunes) == qgramMinRunes {
			d.findNamespaceDeletionCandidates(index, e, collector)
		}

		return
	}

	d.findNamespaceDeletionCandidates(index, e, collector)
}

func (d *detector) findNamespaceDeletionCandidates(index int, e entry, collector *candidateCollector) {
	for pos := range e.namespace {
		d.checkBucket(index, namespaceBucketDelete(e.pkg.Ecosystem, e.localName, e.namespace, pos), collector)
	}
	d.checkBucket(index, namespaceBucket(e.pkg.Ecosystem, e.localName, e.namespace), collector)
}

func (d *detector) findEditDeletionCandidates(index int, e entry, collector *candidateCollector) {
	for pos := range e.pkg.Name {
		d.checkBucket(index, familyBucketDelete(familyEdit, e.pkg.Ecosystem, e.pkg.Name, pos), collector)
	}
	d.checkBucket(index, familyBucket(familyEdit, e.pkg.Ecosystem, e.pkg.Name), collector)
}

func (d *detector) checkBucket(index int, bucket uint64, collector *candidateCollector) {
	if collector.full {
		return
	}

	entries := d.buckets[bucket]
	if len(entries) > maxBucketScan {
		return
	}

	for _, candidateIndex := range entries {
		if candidateIndex <= index {
			continue
		}
		if _, ok := collector.seen[candidateIndex]; ok {
			continue
		}

		finding, ok := classify(d.entries[index], d.entries[candidateIndex])
		if !ok {
			continue
		}
		collector.seen[candidateIndex] = struct{}{}
		collector.findings = append(collector.findings, finding)
		if len(collector.findings) >= maxCandidatesPerPackage {
			collector.full = true

			return
		}
	}
}

func classify(a, b entry) (models.SuspiciousPackage, bool) {
	if a.pkg.Name == b.pkg.Name {
		return models.SuspiciousPackage{}, false
	}

	if impersonatesNamespace(a, b) {
		return newFinding(a, b, models.SimilarityReasonNamespaceImpersonation), true
	}
	if a.skeleton == b.skeleton {
		return newFinding(a, b, models.SimilarityReasonHomoglyph), true
	}
	if editDistanceAtMostOne(a.runes, b.runes) && !isNumericSuffixVariant(a.runes, b.runes) {
		return newFinding(a, b, models.SimilarityReasonEditDistance), true
	}

	return models.SuspiciousPackage{}, false
}

func identityName(ecosystem, name string) string {
	base, _, _ := strings.Cut(ecosystem, ":")
	if !strings.EqualFold(base, "GIT") {
		return name
	}

	normalized := strings.ToLower(name)
	normalized = strings.TrimPrefix(normalized, "https://")
	normalized = strings.TrimPrefix(normalized, "http://")
	normalized = strings.TrimPrefix(normalized, "git://")
	normalized = strings.TrimSuffix(normalized, ".git")

	return normalized
}

func isNumericSuffixVariant(a, b []rune) bool {
	if len(a) == len(b) {
		var differenceIndex int
		haveDifference := false
		for i := range a {
			if a[i] == b[i] {
				continue
			}
			if haveDifference {
				return false
			}
			haveDifference = true
			differenceIndex = i
		}

		return haveDifference &&
			differenceIndex == len(a)-1 &&
			unicode.IsDigit(a[differenceIndex]) &&
			unicode.IsDigit(b[differenceIndex])
	}

	shorter, longer := a, b
	if len(shorter) > len(longer) {
		shorter, longer = longer, shorter
	}
	if len(longer)-len(shorter) != 1 {
		return false
	}

	for i := range shorter {
		if shorter[i] != longer[i] {
			return false
		}
	}

	return unicode.IsDigit(longer[len(longer)-1])
}

func editQgramBuckets(e entry) [qgramBucketCount]uint64 {
	lastStart := len(e.runes) - qgramSize

	return [qgramBucketCount]uint64{
		qgramBucket(e.pkg.Ecosystem, false, e.runes[:qgramSize]),
		qgramBucket(e.pkg.Ecosystem, true, e.runes[lastStart:]),
	}
}

func namespaceQgramBuckets(e entry) [qgramBucketCount]uint64 {
	lastStart := len(e.namespaceRunes) - qgramSize

	return [qgramBucketCount]uint64{
		namespaceQgramBucket(e.pkg.Ecosystem, e.localName, false, e.namespaceRunes[:qgramSize]),
		namespaceQgramBucket(e.pkg.Ecosystem, e.localName, true, e.namespaceRunes[lastStart:]),
	}
}

func impersonatesNamespace(a, b entry) bool {
	if !a.hasNamespace || !b.hasNamespace || a.localName != b.localName {
		return false
	}
	if a.rawNamespace == b.rawNamespace {
		return false
	}

	return editDistanceAtMostOne([]rune(a.namespace), []rune(b.namespace))
}

func newFinding(a, b entry, reason string) models.SuspiciousPackage {
	return models.SuspiciousPackage{
		PackageName:      a.pkg.Name,
		SimilarCandidate: b.pkg.Name,
		Similarity:       similarity(a.skeleton, b.skeleton),
		Verdict:          models.SimilarityVerdictSuspicious,
		Ecosystem:        a.pkg.Ecosystem,
		Reasons:          []string{reason},
	}
}

func sortedFindings(findings []models.SuspiciousPackage) []models.SuspiciousPackage {
	if len(findings) == 0 {
		return nil
	}

	slices.SortFunc(findings, func(a, b models.SuspiciousPackage) int {
		return strings.Compare(
			a.PackageName+"\x00"+a.SimilarCandidate+"\x00"+a.Ecosystem,
			b.PackageName+"\x00"+b.SimilarCandidate+"\x00"+b.Ecosystem,
		)
	})

	return findings
}

func similarity(a, b string) float64 {
	ar := []rune(a)
	br := []rune(b)
	length := max(len(ar), len(br))
	if length == 0 {
		return 0
	}

	score := 1 - float64(levenshtein(ar, br))/float64(length)

	return math.Round(score*100) / 100
}

func levenshtein(a, b []rune) int {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(a) == 0 {
		return len(b)
	}

	previous := make([]int, len(a)+1)
	current := make([]int, len(a)+1)
	for i := range previous {
		previous[i] = i
	}

	for j, bRune := range b {
		current[0] = j + 1
		for i, aRune := range a {
			cost := 1
			if aRune == bRune {
				cost = 0
			}

			current[i+1] = min(
				current[i]+1,
				previous[i+1]+1,
				previous[i]+cost,
			)
		}
		previous, current = current, previous
	}

	return previous[len(a)]
}

func editDistanceAtMostOne(a, b []rune) bool {
	if max(len(a), len(b))-min(len(a), len(b)) > 1 {
		return false
	}

	i, j, edits := 0, 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			i++
			j++

			continue
		}

		edits++
		if edits > 1 {
			return false
		}

		switch {
		case len(a) > len(b):
			i++
		case len(b) > len(a):
			j++
		default:
			i++
			j++
		}
	}

	return edits+(len(a)-i)+(len(b)-j) <= 1
}

func splitNamespace(ecosystem, name string) (string, string, bool) {
	base, _, _ := strings.Cut(ecosystem, ":")

	switch {
	case strings.EqualFold(base, "Maven"):
		namespace, localName, ok := strings.Cut(name, ":")
		if ok && namespace != "" && localName != "" {
			return namespace, localName, true
		}
	case strings.EqualFold(base, "npm"),
		strings.EqualFold(base, "Packagist"),
		strings.EqualFold(base, "Go"),
		strings.EqualFold(base, "GIT"):
		index := strings.LastIndexByte(name, '/')
		if index > 0 && index < len(name)-1 {
			return name[:index], name[index+1:], true
		}
	}

	return "", "", false
}

func skeleton(name string) string {
	mapped := strings.Map(func(r rune) rune {
		switch {
		case r >= '\uFF01' && r <= '\uFF5E':
			r -= '\uFEE0'
		case r == '\u3000':
			r = ' '
		}

		r = unicode.ToLower(r)
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
			return -1
		}
		if replacement, ok := confusableRunes[r]; ok {
			return replacement
		}

		return r
	}, name)

	return skeletonReplacer.Replace(mapped)
}

var skeletonReplacer = strings.NewReplacer("rn", "m", "vv", "w")

var confusableRunes = map[rune]rune{
	// Latin extensions and symbols.
	'ı': 'i', 'ł': 'l', 'đ': 'd', 'ħ': 'h', 'ŧ': 't',
	'0': 'o', '1': 'l', '5': 's', '|': 'l',
	// Cyrillic.
	'а': 'a', 'в': 'b', 'г': 'r', 'д': 'd', 'е': 'e', 'ё': 'e',
	'з': '3', 'и': 'u', 'й': 'u', 'к': 'k', 'л': 'n', 'м': 'm',
	'н': 'h', 'о': 'o', 'п': 'n', 'р': 'p', 'с': 'c', 'т': 't',
	'у': 'y', 'ф': 'f', 'х': 'x', 'ц': 'u', 'ч': '4', 'ш': 'w',
	'щ': 'w', 'ъ': 'b', 'ы': 'b', 'ь': 'b', 'э': 'e', 'ю': 'u',
	'я': 'r', 'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h',
	'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ҽ': 'e', 'ҿ': 'e', 'ӏ': 'l',
	// Greek.
	'α': 'a', 'β': 'b', 'γ': 'y', 'δ': 'd', 'ε': 'e', 'ζ': 'z',
	'η': 'n', 'θ': 'o', 'ι': 'i', 'κ': 'k', 'λ': 'l', 'μ': 'u',
	'ν': 'v', 'ο': 'o', 'π': 'n', 'ρ': 'p', 'σ': 'o', 'ς': 's',
	'τ': 't', 'υ': 'u', 'φ': 'f', 'χ': 'x', 'ψ': 'y', 'ω': 'w',
}

func familyBucket(family byte, ecosystem, value string) uint64 {
	h := fnvOffset
	h = fnvWriteByte(h, family)
	h = fnvWriteString(h, ecosystem)
	h = fnvWriteByte(h, 0)
	h = fnvWriteString(h, value)

	return h
}

func familyBucketDelete(family byte, ecosystem, value string, deletePos int) uint64 {
	h := fnvOffset
	h = fnvWriteByte(h, family)
	h = fnvWriteString(h, ecosystem)
	h = fnvWriteByte(h, 0)
	h = fnvWriteStringExcept(h, value, deletePos)

	return h
}

func qgramBucket(ecosystem string, fromEnd bool, gram []rune) uint64 {
	h := fnvOffset
	h = fnvWriteByte(h, familyEdit)
	h = fnvWriteString(h, ecosystem)
	h = fnvWriteByte(h, 0)
	if fromEnd {
		h = fnvWriteByte(h, 2)
	} else {
		h = fnvWriteByte(h, 1)
	}
	for _, r := range gram {
		h = fnvWriteRune(h, r)
	}

	return h
}

func namespaceBucket(ecosystem, localName, namespace string) uint64 {
	h := fnvOffset
	h = fnvWriteByte(h, familyNamespace)
	h = fnvWriteString(h, ecosystem)
	h = fnvWriteByte(h, 0)
	h = fnvWriteString(h, localName)
	h = fnvWriteByte(h, 0)
	h = fnvWriteString(h, namespace)

	return h
}

func namespaceBucketDelete(ecosystem, localName, namespace string, deletePos int) uint64 {
	h := fnvOffset
	h = fnvWriteByte(h, familyNamespace)
	h = fnvWriteString(h, ecosystem)
	h = fnvWriteByte(h, 0)
	h = fnvWriteString(h, localName)
	h = fnvWriteByte(h, 0)
	h = fnvWriteStringExcept(h, namespace, deletePos)

	return h
}

func namespaceQgramBucket(ecosystem, localName string, fromEnd bool, gram []rune) uint64 {
	h := fnvOffset
	h = fnvWriteByte(h, familyNamespace)
	h = fnvWriteString(h, ecosystem)
	h = fnvWriteByte(h, 0)
	h = fnvWriteString(h, localName)
	h = fnvWriteByte(h, 0)
	if fromEnd {
		h = fnvWriteByte(h, 2)
	} else {
		h = fnvWriteByte(h, 1)
	}
	for _, r := range gram {
		h = fnvWriteRune(h, r)
	}

	return h
}

func fnvWriteByte(h uint64, value byte) uint64 {
	return (h ^ uint64(value)) * fnvPrime
}

func fnvWriteString(h uint64, value string) uint64 {
	for i := range len(value) {
		h = fnvWriteByte(h, value[i])
	}

	return h
}

func fnvWriteRune(h uint64, value rune) uint64 {
	var buffer [utf8.UTFMax]byte
	length := utf8.EncodeRune(buffer[:], value)
	for i := range length {
		h = fnvWriteByte(h, buffer[i])
	}

	return h
}

func fnvWriteStringExcept(h uint64, value string, deletePos int) uint64 {
	for pos := 0; pos < len(value); {
		_, size := utf8.DecodeRuneInString(value[pos:])
		if pos != deletePos {
			h = fnvWriteString(h, value[pos:pos+size])
		}
		pos += size
	}

	return h
}
