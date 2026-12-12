// Package disclosure coordinates one common disclosure deadline across all
// parties and delivers notifications with bounded retries.
package disclosure

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxNotificationLatency is the maximum allowed duration of one coordinated
// notification round.
const MaxNotificationLatency = 5 * time.Minute

const (
	defaultMaxAttempts      = 5
	defaultInitialInterval  = 100 * time.Millisecond
	defaultMaxRetryInterval = 2 * time.Second
	defaultConcurrency      = 8
)

var (
	// ErrInvalidDisclosure indicates that a disclosure or one of its parties is invalid.
	ErrInvalidDisclosure = errors.New("disclosure: invalid disclosure")
	// ErrDuplicateParty indicates that the same party ID appears more than once.
	ErrDuplicateParty = errors.New("disclosure: duplicate party")
	// ErrNoParties indicates that a disclosure has no recipients.
	ErrNoParties = errors.New("disclosure: no parties")
	// ErrNilSender indicates that no notification sender was configured.
	ErrNilSender = errors.New("disclosure: sender is required")
	// ErrNotificationFailed indicates that one or more notifications remain undelivered.
	ErrNotificationFailed = errors.New("disclosure: notification failed")
	// ErrDisclosureNotFound indicates that no delivery state exists for a disclosure.
	ErrDisclosureNotFound = errors.New("disclosure: disclosure not found")
)

// Party is one stakeholder that must receive the same coordinated deadline.
type Party struct {
	ID      string
	Name    string
	Contact string
}

func (p Party) validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("%w: party ID is required", ErrInvalidDisclosure)
	}

	return nil
}

// Disclosure is one vulnerability case and the single deadline shared by all
// parties participating in its coordinated release.
type Disclosure struct {
	ID       string
	Title    string
	Deadline time.Time
	Parties  []Party
}

func (d Disclosure) validate() error {
	if strings.TrimSpace(d.ID) == "" {
		return fmt.Errorf("%w: disclosure ID is required", ErrInvalidDisclosure)
	}
	if d.Deadline.IsZero() {
		return fmt.Errorf("%w: common deadline is required", ErrInvalidDisclosure)
	}
	if len(d.Parties) == 0 {
		return fmt.Errorf("%w: %w", ErrInvalidDisclosure, ErrNoParties)
	}

	seen := make(map[string]struct{}, len(d.Parties))
	for index, party := range d.Parties {
		if err := party.validate(); err != nil {
			return fmt.Errorf("party %d: %w", index, err)
		}
		partyID := strings.TrimSpace(party.ID)
		if _, exists := seen[partyID]; exists {
			return fmt.Errorf("%w: %s", ErrDuplicateParty, partyID)
		}
		seen[partyID] = struct{}{}
	}

	return nil
}

// Notification is the message sent to one party. Every notification for a
// disclosure carries the same Deadline.
type Notification struct {
	DisclosureID string
	PartyID      string
	Deadline     time.Time
	Attempt      int
	SentAt       time.Time
}

// Status is the delivery state for one disclosure and party.
type Status string

const (
	// StatusFailed means the latest delivery round did not succeed.
	StatusFailed Status = "failed"
	// StatusDelivered means the sender acknowledged the notification.
	StatusDelivered Status = "delivered"
)

// Delivery records the outcome of notifying one party.
type Delivery struct {
	DisclosureID string
	PartyID      string
	Status       Status
	Attempts     int
	Deadline     time.Time
	StartedAt    time.Time
	CompletedAt  time.Time
	Latency      time.Duration
	LastError    string
}

// Delivered reports whether the party received the notification.
func (d Delivery) Delivered() bool {
	return d.Status == StatusDelivered
}

// Report summarizes one disclosure round or a retry round.
type Report struct {
	DisclosureID string
	Deadline     time.Time
	Total        int
	Delivered    int
	Failed       int
	Latency      time.Duration
	Deliveries   []Delivery
}

// AllDelivered reports whether every party in the report has a successful delivery.
func (r *Report) AllDelivered() bool {
	return r != nil && r.Total > 0 && r.Delivered == r.Total && r.Failed == 0
}

// FailedDeliveries returns the unsuccessful delivery records in report order.
func (r *Report) FailedDeliveries() []Delivery {
	if r == nil {
		return nil
	}
	failed := make([]Delivery, 0, r.Failed)
	for _, delivery := range r.Deliveries {
		if !delivery.Delivered() {
			failed = append(failed, delivery)
		}
	}

	return failed
}
