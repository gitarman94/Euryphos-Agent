package main

import (
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestOneShotEnrollmentSkipsFleetStartupStagger(t *testing.T) {
  delay, err := agentStartupDelay(true, 10*time.Minute)
  if err != nil {
    t.Fatal(err)
  }
  if delay != 0 {
    t.Fatalf("one-shot enrollment delay=%s, want immediate enrollment", delay)
  }
}

func TestServiceStartupStillUsesConfiguredStaggerWindow(t *testing.T) {
  delay, err := agentStartupDelay(false, 10*time.Minute)
  if err != nil {
    t.Fatal(err)
  }
  if delay < 0 || delay > 10*time.Minute {
    t.Fatalf("service startup delay=%s is outside the configured stagger window", delay)
  }
}

func TestRandomScheduleDelayUsesInclusiveBound(t *testing.T) {
	delay, err := randomScheduleDelayWithSource(10*time.Second, func(limit *big.Int) (*big.Int, error) {
		if limit.Int64() != int64(10*time.Second)+1 { t.Fatalf("random limit=%s", limit) }
		return big.NewInt(int64(10*time.Second)), nil
	})
	if err != nil { t.Fatal(err) }
	if delay != 10*time.Second { t.Fatalf("delay=%s, want upper bound", delay) }
}

func TestRandomScheduleDelayRejectsInvalidRandomSource(t *testing.T) {
	_, err := randomScheduleDelayWithSource(time.Second, func(*big.Int) (*big.Int, error) {
		return big.NewInt(2_000_000_000), nil
	})
	if err == nil { t.Fatal("out-of-range random value accepted") }
	_, err = randomScheduleDelayWithSource(time.Second, func(*big.Int) (*big.Int, error) {
		return nil, errors.New("entropy unavailable")
	})
	if err == nil { t.Fatal("random source failure was ignored") }
}

func TestRetryBackoffIsBoundedAndExponential(t *testing.T) {
	base, ceiling := 30*time.Second, 600*time.Second
	cases := []struct{ attempt uint32; want time.Duration }{
		{0, 30*time.Second}, {1, 60*time.Second}, {2, 120*time.Second},
		{3, 240*time.Second}, {4, 480*time.Second}, {5, 600*time.Second},
		{50, 600*time.Second},
	}
	for _, test := range cases {
		if got := retryBackoffLimit(base, ceiling, test.attempt); got != test.want {
			t.Errorf("attempt %d: cap=%s, want %s", test.attempt, got, test.want)
		}
	}
	if got := retryBackoffLimit(900*time.Second, 600*time.Second, 10); got != 900*time.Second {
		t.Fatalf("customer interval greater than stagger was reduced: %s", got)
	}
}

func TestRandomizedRetryDelayStaysWithinEqualJitterBounds(t *testing.T) {
	delay, err := randomizedRetryDelayWithSource(30*time.Second, 600*time.Second, 1, func(limit *big.Int) (*big.Int, error) {
		if limit.Int64() != int64(30*time.Second)+1 { t.Fatalf("jitter range=%s", limit) }
		return new(big.Int).Sub(limit, big.NewInt(1)), nil
	})
	if err != nil { t.Fatal(err) }
	if delay != 60*time.Second { t.Fatalf("delay=%s, want upper equal-jitter bound", delay) }
	minimum := retryBackoffLimit(30*time.Second, 600*time.Second, 1) / 2
	if delay < minimum { t.Fatalf("delay=%s is below equal-jitter minimum %s", delay, minimum) }
}

func TestIndependentScheduleDrawsCanProduceDifferentOffsets(t *testing.T) {
	values := []int64{10, 20}
	index := 0
	draw := func(limit *big.Int) (*big.Int, error) {
		value := values[index]
		index++
		if big.NewInt(value).Cmp(limit) >= 0 { t.Fatalf("test value %d exceeds limit %s", value, limit) }
		return big.NewInt(value), nil
	}
	first, err := randomScheduleDelayWithSource(time.Minute, draw)
	if err != nil { t.Fatal(err) }
	second, err := randomScheduleDelayWithSource(time.Minute, draw)
	if err != nil { t.Fatal(err) }
	if first == second { t.Fatalf("independent random draws produced identical offsets: %s", first) }
}

func TestZeroStaggerDisablesAddedStartupAndRetryDelay(t *testing.T) {
	delay, err := randomScheduleDelay(0)
	if err != nil || delay != 0 { t.Fatalf("startup delay=%s err=%v", delay, err) }
	retry, err := randomizedRetryDelay(30*time.Second, 0, 5)
	if err != nil || retry != 30*time.Second { t.Fatalf("retry delay=%s err=%v", retry, err) }
}



func TestRandomizedCheckinDelayPreservesCadenceWithBoundedJitter(t *testing.T) {
	interval := 30 * time.Second
	stagger := 10 * time.Minute
	delay, err := randomizedCheckinDelayWithSource(interval, stagger, func(limit *big.Int) (*big.Int, error) {
		want := int64(interval/4) + 1
		if limit.Int64() != want {
			t.Fatalf("check-in jitter limit=%s, want %d", limit, want)
		}
		return new(big.Int).Sub(limit, big.NewInt(1)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if delay != interval+interval/4 {
		t.Fatalf("check-in delay=%s, want upper bounded delay %s", delay, interval+interval/4)
	}
}

func TestRandomizedCheckinDelayHonorsSmallerStagger(t *testing.T) {
	interval := 120 * time.Second
	stagger := 7 * time.Second
	delay, err := randomizedCheckinDelayWithSource(interval, stagger, func(limit *big.Int) (*big.Int, error) {
		if limit.Int64() != int64(stagger)+1 {
			t.Fatalf("check-in jitter limit=%s", limit)
		}
		return big.NewInt(int64(stagger)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if delay != interval+stagger {
		t.Fatalf("check-in delay=%s, want %s", delay, interval+stagger)
	}
}

func TestRandomizedInventoryDelaySpreadsWorkAcrossFullStagger(t *testing.T) {
	delay, err := randomizedInventoryDelayWithSource(15*time.Minute, 10*time.Minute, func(limit *big.Int) (*big.Int, error) {
		if limit.Int64() != int64(10*time.Minute)+1 {
			t.Fatalf("inventory jitter limit=%s", limit)
		}
		return big.NewInt(int64(10 * time.Minute)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if delay != 25*time.Minute {
		t.Fatalf("inventory delay=%s, want 25m", delay)
	}
}
