package disclosure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Coordinator fans one coordinated disclosure out to all parties, retries
// failed sends, and retains delivery state for later retry rounds.
type Coordinator struct {
	config Config
	sender Sender

	mu     sync.RWMutex
	states map[deliveryKey]*deliveryState
}

type deliveryKey struct {
	disclosureID string
	partyID      string
}

type deliveryState struct {
	mu           sync.Mutex
	delivery     Delivery
	notification Notification
}

type deliveryTask struct {
	state        *deliveryState
	notification Notification
}

// NewCoordinator creates a coordinator with validated defaults.
func NewCoordinator(sender Sender, config Config) (*Coordinator, error) {
	if sender == nil {
		return nil, ErrNilSender
	}

	return &Coordinator{
		config: config.withDefaults(),
		sender: sender,
		states: make(map[deliveryKey]*deliveryState),
	}, nil
}

// Disclose validates one disclosure, sends its common deadline to every
// party concurrently, and returns the complete delivery report.
func (c *Coordinator) Disclose(ctx context.Context, disclosure Disclosure) (*Report, error) {
	if c == nil {
		return nil, errors.New("disclosure: nil coordinator")
	}
	if err := disclosure.validate(); err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithTimeout(ctx, c.config.NotificationTimeout)
	defer cancel()

	started := c.config.Now()
	tasks := make([]deliveryTask, 0, len(disclosure.Parties))
	for _, party := range disclosure.Parties {
		party.ID = strings.TrimSpace(party.ID)
		key := deliveryKey{disclosureID: disclosure.ID, partyID: party.ID}
		c.mu.Lock()
		state := c.states[key]
		if state == nil {
			state = &deliveryState{}
			c.states[key] = state
		}
		c.mu.Unlock()

		tasks = append(tasks, deliveryTask{
			state: state,
			notification: Notification{
				DisclosureID: disclosure.ID,
				PartyID:      party.ID,
				Deadline:     disclosure.Deadline,
			},
		})
	}

	deliveries := c.fanOut(runCtx, tasks)
	report := newReport(disclosure.ID, disclosure.Deadline, deliveries, c.config.Now().Sub(started))
	if report.Failed > 0 {
		return report, reportError(report)
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}

	return report, nil
}

// RetryFailed retries every failed delivery for one disclosure. Successful
// deliveries are not sent again.
func (c *Coordinator) RetryFailed(ctx context.Context, disclosureID string) (*Report, error) {
	if c == nil {
		return nil, errors.New("disclosure: nil coordinator")
	}
	disclosureID = strings.TrimSpace(disclosureID)
	if disclosureID == "" {
		return nil, fmt.Errorf("%w: disclosure ID is required", ErrInvalidDisclosure)
	}

	c.mu.RLock()
	tasks := make([]deliveryTask, 0)
	for key, state := range c.states {
		if key.disclosureID != disclosureID {
			continue
		}
		state.mu.Lock()
		if state.delivery.Status == StatusFailed {
			tasks = append(tasks, deliveryTask{
				state:        state,
				notification: state.notification,
			})
		}
		state.mu.Unlock()
	}
	c.mu.RUnlock()

	if len(tasks) == 0 {
		return c.Report(disclosureID)
	}

	runCtx, cancel := context.WithTimeout(ctx, c.config.NotificationTimeout)
	defer cancel()

	c.fanOut(runCtx, tasks)
	report, err := c.Report(disclosureID)
	if err != nil {
		return nil, err
	}
	if report.Failed > 0 {
		return report, reportError(report)
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}

	return report, nil
}

// Report returns the stored delivery state for one disclosure, ordered by party ID.
func (c *Coordinator) Report(disclosureID string) (*Report, error) {
	if c == nil {
		return nil, errors.New("disclosure: nil coordinator")
	}
	disclosureID = strings.TrimSpace(disclosureID)

	c.mu.RLock()
	states := make([]*deliveryState, 0)
	for key, state := range c.states {
		if key.disclosureID == disclosureID {
			states = append(states, state)
		}
	}
	c.mu.RUnlock()

	if len(states) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrDisclosureNotFound, disclosureID)
	}

	deliveries := make([]Delivery, 0, len(states))
	var deadline time.Time
	for _, state := range states {
		state.mu.Lock()
		delivery := state.delivery
		state.mu.Unlock()
		deliveries = append(deliveries, delivery)
		if deadline.IsZero() {
			deadline = delivery.Deadline
		}
	}
	slices.SortFunc(deliveries, func(left, right Delivery) int {
		return strings.Compare(left.PartyID, right.PartyID)
	})

	return newReport(disclosureID, deadline, deliveries, 0), nil
}

// Delivery returns the stored delivery for one disclosure and party.
func (c *Coordinator) Delivery(disclosureID, partyID string) (Delivery, bool) {
	if c == nil {
		return Delivery{}, false
	}
	key := deliveryKey{disclosureID: disclosureID, partyID: partyID}
	c.mu.RLock()
	state := c.states[key]
	c.mu.RUnlock()
	if state == nil {
		return Delivery{}, false
	}

	state.mu.Lock()
	defer state.mu.Unlock()

	return state.delivery, true
}

func (c *Coordinator) fanOut(ctx context.Context, tasks []deliveryTask) []Delivery {
	semaphore := make(chan struct{}, c.config.Concurrency)
	deliveries := make([]Delivery, len(tasks))
	var waitGroup sync.WaitGroup

	for index, task := range tasks {
		waitGroup.Go(func() {
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				delivery := Delivery{
					DisclosureID: task.notification.DisclosureID,
					PartyID:      task.notification.PartyID,
					Status:       StatusFailed,
					Deadline:     task.notification.Deadline,
					StartedAt:    c.config.Now(),
					CompletedAt:  c.config.Now(),
					LastError:    ctx.Err().Error(),
				}
				deliveries[index] = delivery
				c.storeDelivery(task.state, delivery, task.notification)

				return
			}

			deliveries[index] = c.deliver(ctx, task.state, task.notification)
		})
	}

	waitGroup.Wait()

	return deliveries
}

func (c *Coordinator) deliver(ctx context.Context, state *deliveryState, notification Notification) Delivery {
	state.mu.Lock()
	defer state.mu.Unlock()

	started := c.config.Now()
	delivery := Delivery{
		DisclosureID: notification.DisclosureID,
		PartyID:      notification.PartyID,
		Status:       StatusFailed,
		Deadline:     notification.Deadline,
		StartedAt:    started,
	}

	var lastError error
	for attempt := 1; attempt <= c.config.Retry.MaxAttempts; attempt++ {
		notification.Attempt = attempt
		notification.SentAt = c.config.Now()

		sendErr := c.sender.Send(ctx, notification)
		delivery.Attempts = attempt
		if sendErr == nil {
			delivery.Status = StatusDelivered
			delivery.LastError = ""
			delivery.CompletedAt = c.config.Now()
			delivery.Latency = delivery.CompletedAt.Sub(started)
			state.delivery = delivery
			state.notification = notification

			return delivery
		}

		lastError = sendErr
		delivery.LastError = sendErr.Error()
		if attempt == c.config.Retry.MaxAttempts || !c.waitRetry(ctx, c.config.Retry.delay(attempt)) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				delivery.LastError = fmt.Sprintf("%s: %v", sendErr, ctxErr)
			}

			break
		}
	}

	delivery.Status = StatusFailed
	delivery.CompletedAt = c.config.Now()
	delivery.Latency = delivery.CompletedAt.Sub(started)
	if delivery.LastError == "" && lastError != nil {
		delivery.LastError = lastError.Error()
	}
	state.delivery = delivery
	state.notification = notification

	return delivery
}

func (c *Coordinator) waitRetry(ctx context.Context, delay time.Duration) bool {
	if err := ctx.Err(); err != nil {
		return false
	}
	if delay <= 0 {
		return true
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *Coordinator) storeDelivery(state *deliveryState, delivery Delivery, notification Notification) {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.delivery = delivery
	state.notification = notification
}

func newReport(disclosureID string, deadline time.Time, deliveries []Delivery, latency time.Duration) *Report {
	report := &Report{
		DisclosureID: disclosureID,
		Deadline:     deadline,
		Total:        len(deliveries),
		Latency:      latency,
		Deliveries:   append([]Delivery(nil), deliveries...),
	}
	for _, delivery := range deliveries {
		if delivery.Delivered() {
			report.Delivered++
		} else {
			report.Failed++
		}
	}

	return report
}

func reportError(report *Report) error {
	failures := make([]error, 0, report.Failed)
	for _, delivery := range report.Deliveries {
		if delivery.Delivered() {
			continue
		}
		reason := delivery.LastError
		if reason == "" {
			reason = "unknown delivery error"
		}
		failures = append(failures, fmt.Errorf("party %s: %s", delivery.PartyID, reason))
	}

	return fmt.Errorf("%w: %d of %d parties failed: %w", ErrNotificationFailed, report.Failed, report.Total, errors.Join(failures...))
}
