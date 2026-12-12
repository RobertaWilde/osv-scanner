package disclosure

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recordingSender struct {
	mu        sync.Mutex
	calls     []Notification
	fail      func(Notification) error
	started   chan struct{}
	release   <-chan struct{}
	active    atomic.Int64
	maxActive atomic.Int64
}

func (s *recordingSender) Send(ctx context.Context, notification Notification) error {
	s.mu.Lock()
	s.calls = append(s.calls, notification)
	fail := s.fail
	s.mu.Unlock()

	if s.started != nil {
		active := s.active.Add(1)
		for {
			maximum := s.maxActive.Load()
			if active <= maximum || s.maxActive.CompareAndSwap(maximum, active) {
				break
			}
		}
		defer s.active.Add(-1)

		select {
		case s.started <- struct{}{}:
		default:
		}
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if fail != nil {
		return fail(notification)
	}

	return nil
}

func (s *recordingSender) Calls() []Notification {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Notification(nil), s.calls...)
}

func (s *recordingSender) Count(partyID string) int {
	count := 0
	for _, call := range s.Calls() {
		if call.PartyID == partyID {
			count++
		}
	}

	return count
}

func newTestCoordinator(t *testing.T, sender Sender, config Config) *Coordinator {
	t.Helper()
	coordinator, err := NewCoordinator(sender, config)
	if err != nil {
		t.Fatalf("NewCoordinator() error = %v", err)
	}

	return coordinator
}

func testDisclosure(id string, partyIDs ...string) Disclosure {
	parties := make([]Party, 0, len(partyIDs))
	for _, partyID := range partyIDs {
		parties = append(parties, Party{
			ID:      partyID,
			Name:    partyID + " security team",
			Contact: "security@" + partyID + ".example",
		})
	}

	return Disclosure{
		ID:       id,
		Title:    "coordinated test vulnerability",
		Deadline: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		Parties:  parties,
	}
}

func TestDisclosureValidation(t *testing.T) {
	t.Parallel()

	commonDeadline := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		disclosure Disclosure
		wantErr    error
	}{
		{
			name:       "missing disclosure ID",
			disclosure: Disclosure{Deadline: commonDeadline, Parties: []Party{{ID: "vendor-a"}}},
			wantErr:    ErrInvalidDisclosure,
		},
		{
			name:       "missing deadline",
			disclosure: Disclosure{ID: "case", Parties: []Party{{ID: "vendor-a"}}},
			wantErr:    ErrInvalidDisclosure,
		},
		{
			name:       "no parties",
			disclosure: Disclosure{ID: "case", Deadline: commonDeadline},
			wantErr:    ErrNoParties,
		},
		{
			name: "missing party ID",
			disclosure: Disclosure{
				ID:       "case",
				Deadline: commonDeadline,
				Parties:  []Party{{Name: "vendor-a"}},
			},
			wantErr: ErrInvalidDisclosure,
		},
		{
			name: "duplicate party",
			disclosure: Disclosure{
				ID:       "case",
				Deadline: commonDeadline,
				Parties:  []Party{{ID: "vendor-a"}, {ID: "vendor-a"}},
			},
			wantErr: ErrDuplicateParty,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := test.disclosure.validate()
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("validate() error = %v, want %v", err, test.wantErr)
			}
		})
	}
}

func TestConsistentDeadlineAcrossParties(t *testing.T) {
	t.Parallel()

	sender := &recordingSender{}
	coordinator := newTestCoordinator(t, sender, Config{
		Retry: RetryPolicy{MaxAttempts: 1},
	})
	disclosure := testDisclosure("case-consistent-deadline", "vendor-a", "vendor-b", "vendor-c")

	report, err := coordinator.Disclose(context.Background(), disclosure)
	if err != nil {
		t.Fatalf("Disclose() error = %v", err)
	}
	if !report.AllDelivered() {
		t.Fatalf("report = %+v, want all delivered", report)
	}

	calls := sender.Calls()
	if len(calls) != len(disclosure.Parties) {
		t.Fatalf("sender calls = %d, want %d", len(calls), len(disclosure.Parties))
	}

	firstDeadline := calls[0].Deadline
	if !firstDeadline.Equal(disclosure.Deadline) {
		t.Fatalf("notification deadline = %v, want disclosure deadline %v", firstDeadline, disclosure.Deadline)
	}
	for _, call := range calls[1:] {
		if !call.Deadline.Equal(firstDeadline) {
			t.Fatalf("party %s deadline = %v, want common deadline %v", call.PartyID, call.Deadline, firstDeadline)
		}
	}
	for _, delivery := range report.Deliveries {
		if !delivery.Deadline.Equal(firstDeadline) {
			t.Fatalf("delivery for %s deadline = %v, want %v", delivery.PartyID, delivery.Deadline, firstDeadline)
		}
	}
}

func TestNotificationLatencyWithinFiveMinutes(t *testing.T) {
	t.Parallel()

	if MaxNotificationLatency != 5*time.Minute {
		t.Fatalf("MaxNotificationLatency = %v, want 5m", MaxNotificationLatency)
	}
	if got := (Config{}).withDefaults().NotificationTimeout; got != MaxNotificationLatency {
		t.Fatalf("default timeout = %v, want %v", got, MaxNotificationLatency)
	}

	sender := SenderFunc(func(context.Context, Notification) error {
		time.Sleep(5 * time.Millisecond)
		return nil
	})
	coordinator := newTestCoordinator(t, sender, Config{
		Retry: RetryPolicy{MaxAttempts: 1},
	})
	disclosure := testDisclosure("case-latency", "vendor-a", "vendor-b", "vendor-c")

	started := time.Now()
	report, err := coordinator.Disclose(context.Background(), disclosure)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("Disclose() error = %v", err)
	}
	if !report.AllDelivered() {
		t.Fatalf("report = %+v, want all delivered", report)
	}
	if elapsed > MaxNotificationLatency {
		t.Fatalf("round latency = %v, exceeds %v", elapsed, MaxNotificationLatency)
	}
	if elapsed > time.Second {
		t.Fatalf("successful round latency = %v, want under 1s", elapsed)
	}
	for _, delivery := range report.Deliveries {
		if delivery.Latency > MaxNotificationLatency {
			t.Fatalf("party %s latency = %v, exceeds %v", delivery.PartyID, delivery.Latency, MaxNotificationLatency)
		}
	}
}

func TestNotificationTimeoutBoundsBlockedSender(t *testing.T) {
	t.Parallel()

	sender := SenderFunc(func(ctx context.Context, _ Notification) error {
		<-ctx.Done()
		return ctx.Err()
	})
	coordinator := newTestCoordinator(t, sender, Config{
		NotificationTimeout: 20 * time.Millisecond,
		Retry:               RetryPolicy{MaxAttempts: 1},
	})
	disclosure := testDisclosure("case-timeout", "vendor-a")

	started := time.Now()
	report, err := coordinator.Disclose(context.Background(), disclosure)
	elapsed := time.Since(started)
	if !errors.Is(err, ErrNotificationFailed) {
		t.Fatalf("Disclose() error = %v, want ErrNotificationFailed", err)
	}
	if report.Delivered != 0 || report.Failed != 1 {
		t.Fatalf("report = %+v, want one failed delivery", report)
	}
	if elapsed > time.Second {
		t.Fatalf("timeout round took %v, want under 1s", elapsed)
	}
}

func TestFailedNotificationRetriedUntilSuccess(t *testing.T) {
	t.Parallel()

	sender := &recordingSender{
		fail: func(notification Notification) error {
			if notification.PartyID == "flaky" && notification.Attempt < 3 {
				return errors.New("temporary notification failure")
			}

			return nil
		},
	}
	coordinator := newTestCoordinator(t, sender, Config{
		Retry: RetryPolicy{
			MaxAttempts:     3,
			InitialInterval: time.Millisecond,
			MaxInterval:     5 * time.Millisecond,
			Multiplier:      2,
		},
	})
	disclosure := testDisclosure("case-retry-success", "flaky", "stable")

	report, err := coordinator.Disclose(context.Background(), disclosure)
	if err != nil {
		t.Fatalf("Disclose() error = %v", err)
	}
	if !report.AllDelivered() {
		t.Fatalf("report = %+v, want all delivered after retries", report)
	}
	if got := sender.Count("flaky"); got != 3 {
		t.Fatalf("flaky party calls = %d, want 3", got)
	}
	delivery, ok := coordinator.Delivery(disclosure.ID, "flaky")
	if !ok {
		t.Fatal("stored delivery for flaky party not found")
	}
	if delivery.Attempts != 3 || !delivery.Delivered() {
		t.Fatalf("delivery = %+v, want delivered on attempt 3", delivery)
	}
}

func TestFailedNotificationCanBeRetriedInLaterRound(t *testing.T) {
	t.Parallel()

	var endpointAvailable atomic.Bool
	endpointAvailable.Store(false)
	sender := &recordingSender{
		fail: func(Notification) error {
			if endpointAvailable.Load() {
				return nil
			}

			return errors.New("endpoint unavailable")
		},
	}
	coordinator := newTestCoordinator(t, sender, Config{
		Retry: RetryPolicy{MaxAttempts: 1, InitialInterval: time.Millisecond},
	})
	disclosure := testDisclosure("case-retry-later", "vendor-a")

	report, err := coordinator.Disclose(context.Background(), disclosure)
	if !errors.Is(err, ErrNotificationFailed) {
		t.Fatalf("first Disclose() error = %v, want ErrNotificationFailed", err)
	}
	if report.Failed != 1 || report.Delivered != 0 {
		t.Fatalf("first report = %+v, want one failure", report)
	}
	if got := sender.Count("vendor-a"); got != 1 {
		t.Fatalf("initial calls = %d, want 1", got)
	}

	endpointAvailable.Store(true)
	retryReport, err := coordinator.RetryFailed(context.Background(), disclosure.ID)
	if err != nil {
		t.Fatalf("RetryFailed() error = %v", err)
	}
	if !retryReport.AllDelivered() {
		t.Fatalf("retry report = %+v, want all delivered", retryReport)
	}
	if got := sender.Count("vendor-a"); got != 2 {
		t.Fatalf("total calls = %d, want 2", got)
	}
	delivery, ok := coordinator.Delivery(disclosure.ID, "vendor-a")
	if !ok || !delivery.Delivered() {
		t.Fatalf("final delivery = %+v, ok=%v, want delivered", delivery, ok)
	}
}

func TestConcurrentDispatchProcessesEveryParty(t *testing.T) {
	t.Parallel()

	const partyCount = 64
	partyIDs := make([]string, partyCount)
	for index := range partyIDs {
		partyIDs[index] = fmt.Sprintf("party-%02d", index)
	}

	release := make(chan struct{})
	sender := &recordingSender{
		started: make(chan struct{}, partyCount),
		release: release,
	}
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })

	coordinator := newTestCoordinator(t, sender, Config{
		Concurrency: partyCount,
		Retry:       RetryPolicy{MaxAttempts: 1},
	})
	disclosure := testDisclosure("case-concurrent-parties", partyIDs...)

	type discloseResult struct {
		report *Report
		err    error
	}
	resultCh := make(chan discloseResult, 1)
	go func() {
		report, err := coordinator.Disclose(context.Background(), disclosure)
		resultCh <- discloseResult{report: report, err: err}
	}()

	for index := range partyCount {
		select {
		case <-sender.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for party %d to start", index)
		}
	}
	releaseOnce.Do(func() { close(release) })

	select {
	case result := <-resultCh:
		if result.err != nil {
			t.Fatalf("Disclose() error = %v", result.err)
		}
		if !result.report.AllDelivered() || result.report.Total != partyCount {
			t.Fatalf("report = %+v, want %d delivered", result.report, partyCount)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Disclose() did not finish after releasing senders")
	}

	calls := sender.Calls()
	if len(calls) != partyCount {
		t.Fatalf("sender calls = %d, want %d", len(calls), partyCount)
	}
	seen := make(map[string]struct{}, partyCount)
	for _, call := range calls {
		if _, exists := seen[call.PartyID]; exists {
			t.Fatalf("party %s was notified more than once", call.PartyID)
		}
		seen[call.PartyID] = struct{}{}
	}
	for _, partyID := range partyIDs {
		if _, exists := seen[partyID]; !exists {
			t.Fatalf("party %s was omitted", partyID)
		}
	}
	if active := sender.maxActive.Load(); active != partyCount {
		t.Fatalf("maximum concurrent senders = %d, want %d", active, partyCount)
	}
}

func TestConcurrentDisclosuresPreserveEveryNotification(t *testing.T) {
	t.Parallel()

	const disclosureCount = 16
	const partiesPerDisclosure = 8
	sender := &recordingSender{}
	coordinator := newTestCoordinator(t, sender, Config{
		Concurrency: 32,
		Retry:       RetryPolicy{MaxAttempts: 1},
	})

	var waitGroup sync.WaitGroup
	errCh := make(chan error, disclosureCount)
	for index := range disclosureCount {
		waitGroup.Go(func() {
			partyIDs := make([]string, partiesPerDisclosure)
			for partyIndex := range partyIDs {
				partyIDs[partyIndex] = fmt.Sprintf("party-%d", partyIndex)
			}
			disclosure := testDisclosure(fmt.Sprintf("concurrent-case-%03d", index), partyIDs...)
			report, err := coordinator.Disclose(context.Background(), disclosure)
			if err != nil {
				errCh <- err
				return
			}
			if !report.AllDelivered() {
				errCh <- fmt.Errorf("disclosure %s report = %+v", disclosure.ID, report)
			}
		})
	}
	waitGroup.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	expectedCalls := disclosureCount * partiesPerDisclosure
	calls := sender.Calls()
	if len(calls) != expectedCalls {
		t.Fatalf("sender calls = %d, want %d", len(calls), expectedCalls)
	}
	keys := make(map[string]int, expectedCalls)
	for _, call := range calls {
		keys[call.DisclosureID+"/"+call.PartyID]++
	}
	if len(keys) != expectedCalls {
		t.Fatalf("unique notification keys = %d, want %d", len(keys), expectedCalls)
	}
	for key, count := range keys {
		if count != 1 {
			t.Fatalf("key %s received %d notifications, want 1", key, count)
		}
	}
}

func TestOneHundredConsecutiveDisclosuresWithoutDelay(t *testing.T) {
	t.Parallel()

	const disclosureCount = 100
	const partyCount = 5
	sender := &recordingSender{}
	coordinator := newTestCoordinator(t, sender, Config{
		Concurrency: 16,
		Retry:       RetryPolicy{MaxAttempts: 1},
	})

	baseDeadline := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var maximumRound time.Duration
	overallStarted := time.Now()

	for index := range disclosureCount {
		expectedDeadline := baseDeadline.Add(time.Duration(index) * time.Minute)
		partyIDs := make([]string, partyCount)
		for partyIndex := range partyIDs {
			partyIDs[partyIndex] = fmt.Sprintf("party-%d", partyIndex)
		}
		disclosure := testDisclosure(fmt.Sprintf("sequential-case-%03d", index), partyIDs...)
		disclosure.Deadline = expectedDeadline

		started := time.Now()
		report, err := coordinator.Disclose(context.Background(), disclosure)
		roundLatency := time.Since(started)
		if roundLatency > maximumRound {
			maximumRound = roundLatency
		}
		if err != nil {
			t.Fatalf("disclosure %d Disclose() error = %v", index, err)
		}
		if !report.AllDelivered() {
			t.Fatalf("disclosure %d report = %+v", index, report)
		}
		if roundLatency > time.Second {
			t.Fatalf("disclosure %d round latency = %v, want under 1s", index, roundLatency)
		}
		for _, delivery := range report.Deliveries {
			if delivery.Attempts != 1 {
				t.Fatalf("disclosure %d party %s attempts = %d, want 1 on success", index, delivery.PartyID, delivery.Attempts)
			}
			if delivery.Latency > MaxNotificationLatency {
				t.Fatalf("disclosure %d party %s latency = %v, exceeds 5m", index, delivery.PartyID, delivery.Latency)
			}
			if !delivery.Deadline.Equal(expectedDeadline) {
				t.Fatalf("disclosure %d party %s deadline = %v, want %v", index, delivery.PartyID, delivery.Deadline, expectedDeadline)
			}
		}
	}

	overallLatency := time.Since(overallStarted)
	expectedCalls := disclosureCount * partyCount
	calls := sender.Calls()
	if len(calls) != expectedCalls {
		t.Fatalf("sender calls = %d, want %d", len(calls), expectedCalls)
	}
	keys := make(map[string]int, expectedCalls)
	for _, call := range calls {
		keys[call.DisclosureID+"/"+call.PartyID]++
	}
	if len(keys) != expectedCalls {
		t.Fatalf("unique keys = %d, want %d", len(keys), expectedCalls)
	}
	for key, count := range keys {
		if count != 1 {
			t.Fatalf("key %s count = %d, want 1", key, count)
		}
	}
	t.Logf("completed %d disclosures and %d notifications in %v; maximum round %v", disclosureCount, expectedCalls, overallLatency, maximumRound)
}
