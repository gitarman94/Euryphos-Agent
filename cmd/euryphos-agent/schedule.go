package main

import (
	"crypto/rand"
	"errors"
	"math/big"
	"time"
)

const (
	defaultRandomStaggerSeconds = 600
	maxRandomStaggerSeconds = int((1<<63 - 1) / int64(time.Second))
)

type scheduleRandomInt func(*big.Int) (*big.Int, error)

// agentStartupDelay keeps one-shot enrollment responsive; fleet staggering
// applies to service startup, not an administrator waiting for installation.
func agentStartupDelay(enrollOnce bool, staggerWindow time.Duration) (time.Duration, error) {
  if enrollOnce {
    return 0, nil
  }
  return randomScheduleDelay(staggerWindow)
}

// randomScheduleDelay returns a randomized delay for a scheduled operation.
func randomScheduleDelay(max time.Duration) (time.Duration, error) {
	return randomScheduleDelayWithSource(max, func(limit *big.Int) (*big.Int, error) {
		return rand.Int(rand.Reader, limit)
	})
}

// randomScheduleDelayWithSource returns a randomized delay using the supplied random source.
func randomScheduleDelayWithSource(max time.Duration, draw scheduleRandomInt) (time.Duration, error) {
	if max <= 0 { return 0, nil }
	if draw == nil { return 0, errors.New("schedule random source is required") }
	limit := big.NewInt(int64(max) + 1)
	value, err := draw(limit)
	if err != nil { return 0, err }
	if value == nil || value.Sign() < 0 || value.Cmp(limit) >= 0 {
		return 0, errors.New("schedule random source returned a value outside its requested range")
	}
	return time.Duration(value.Int64()), nil
}

// retryBackoffLimit returns the maximum retry backoff interval.
func retryBackoffLimit(base, stagger time.Duration, attempt uint32) time.Duration {
	if base <= 0 { return 0 }
	if stagger <= 0 { return base }
	maximum := stagger
	if maximum < base { maximum = base }
	limit := base
	for i := uint32(0); i < attempt && limit < maximum; i++ {
		if limit > maximum/2 {
			limit = maximum
		} else {
			limit *= 2
		}
	}
	if limit > maximum { return maximum }
	return limit
}

// randomizedRetryDelay returns a jittered retry delay within the configured limit.
func randomizedRetryDelay(base, stagger time.Duration, attempt uint32) (time.Duration, error) {
	return randomizedRetryDelayWithSource(base, stagger, attempt, func(limit *big.Int) (*big.Int, error) {
		return rand.Int(rand.Reader, limit)
	})
}

// randomizedRetryDelayWithSource returns a jittered retry delay using the supplied random source.
func randomizedRetryDelayWithSource(base, stagger time.Duration, attempt uint32, draw scheduleRandomInt) (time.Duration, error) {
	if stagger <= 0 { return base, nil }
	limit := retryBackoffLimit(base, stagger, attempt)
	if limit <= 0 { return 0, nil }
	// Equal jitter avoids immediate retry storms while preserving a hard
	// exponential cap. The configured stagger window is the maximum cap.
	minimum := limit / 2
	spread := limit - minimum
	extra, err := randomScheduleDelayWithSource(spread, draw)
	if err != nil { return 0, err }
	return minimum + extra, nil
}



// randomizedCheckinDelay preserves the configured heartbeat cadence while
// adding a bounded per-cycle offset. The cap is one quarter of the interval
// so jitter cannot silently multiply the configured offline-detection window.
func randomizedCheckinDelay(interval, stagger time.Duration) (time.Duration, error) {
	return randomizedCheckinDelayWithSource(interval, stagger, func(limit *big.Int) (*big.Int, error) {
		return rand.Int(rand.Reader, limit)
	})
}

// randomizedCheckinDelayWithSource returns a jittered delay before the next check-in.
func randomizedCheckinDelayWithSource(interval, stagger time.Duration, draw scheduleRandomInt) (time.Duration, error) {
	if interval <= 0 {
		return 0, errors.New("check-in interval must be positive")
	}
	if stagger <= 0 {
		return interval, nil
	}
	maxJitter := interval / 4
	if maxJitter > stagger {
		maxJitter = stagger
	}
	jitter, err := randomScheduleDelayWithSource(maxJitter, draw)
	if err != nil {
		return 0, err
	}
	return interval + jitter, nil
}

// randomizedInventoryDelay spreads full inventory work across the configured
// stagger window without changing the customer's minimum inventory interval.
func randomizedInventoryDelay(interval, stagger time.Duration) (time.Duration, error) {
	return randomizedInventoryDelayWithSource(interval, stagger, func(limit *big.Int) (*big.Int, error) {
		return rand.Int(rand.Reader, limit)
	})
}

// randomizedInventoryDelayWithSource returns a jittered delay before the next inventory run.
func randomizedInventoryDelayWithSource(interval, stagger time.Duration, draw scheduleRandomInt) (time.Duration, error) {
	if interval <= 0 {
		return 0, errors.New("inventory interval must be positive")
	}
	jitter, err := randomScheduleDelayWithSource(stagger, draw)
	if err != nil {
		return 0, err
	}
	return interval + jitter, nil
}
