package disclosure

import "time"

// RetryPolicy controls attempts within one notification round.
type RetryPolicy struct {
	MaxAttempts     int
	InitialInterval time.Duration
	MaxInterval     time.Duration
	Multiplier      float64
}

func (p RetryPolicy) withDefaults() RetryPolicy {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = defaultMaxAttempts
	}
	if p.InitialInterval <= 0 {
		p.InitialInterval = defaultInitialInterval
	}
	if p.MaxInterval <= 0 {
		p.MaxInterval = defaultMaxRetryInterval
	}
	if p.Multiplier <= 0 {
		p.Multiplier = 2
	}
	if p.InitialInterval > p.MaxInterval {
		p.InitialInterval = p.MaxInterval
	}

	return p
}

func (p RetryPolicy) delay(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}

	delay := float64(p.InitialInterval)
	for current := 1; current < attempt; current++ {
		delay *= p.Multiplier
		if delay > float64(p.MaxInterval) {
			return p.MaxInterval
		}
	}

	return time.Duration(delay)
}

// Config configures the coordinator's latency budget, concurrency, retries,
// and clock.
type Config struct {
	NotificationTimeout time.Duration
	Concurrency         int
	Retry               RetryPolicy
	Now                 func() time.Time
}

func (c Config) withDefaults() Config {
	if c.NotificationTimeout <= 0 || c.NotificationTimeout > MaxNotificationLatency {
		c.NotificationTimeout = MaxNotificationLatency
	}
	if c.Concurrency <= 0 {
		c.Concurrency = defaultConcurrency
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	c.Retry = c.Retry.withDefaults()

	return c
}
