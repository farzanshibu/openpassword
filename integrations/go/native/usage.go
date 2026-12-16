package native

// Item usage reports, as the TypeScript SDK sends them (packages/sdk/src/usage.ts), so reads by programs show up
// in the account's usage reports and the Events API like reads in the apps: the item's and vault's ids, the action
// and the kind of field, never titles or values. Best effort: batched, sent in the background, dropped on failure.
// The server ignores them when the account turned "Report item usage" off.

import (
	"context"
	"sync"
	"time"
)

const (
	usageTimeout      = 800 * time.Millisecond
	usageBatch        = 250 * time.Millisecond
	usageSpacing      = time.Second
	usagePauseOnError = time.Minute
	usageMaxBatch     = 200
	usageMaxPending   = 2000
)

type usageReporter struct {
	send func(ctx context.Context, events []usageEvent) error

	mu          sync.Mutex
	pending     map[string]usageEvent
	order       []string
	timer       *time.Timer
	lastSent    time.Time
	pausedUntil time.Time
	sending     sync.WaitGroup
}

func newUsageReporter(send func(ctx context.Context, events []usageEvent) error) *usageReporter {
	return &usageReporter{send: send, pending: map[string]usageEvent{}}
}

func (u *usageReporter) record(it *Item, action, field string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if time.Now().Before(u.pausedUntil) || len(u.pending) >= usageMaxPending {
		return
	}
	// the same read several times within one batch is one event
	key := it.ID + " " + action + " " + field
	if _, ok := u.pending[key]; !ok {
		u.order = append(u.order, key)
	}
	u.pending[key] = usageEvent{ItemID: it.ID, VaultID: it.VaultID, Action: action, Field: field, At: time.Now().UnixMilli()}
	if u.timer == nil {
		wait := max(usageBatch, time.Until(u.lastSent.Add(usageSpacing)))
		u.timer = time.AfterFunc(wait, u.drain)
	}
}

func (u *usageReporter) drain() {
	u.mu.Lock()
	if u.timer != nil {
		u.timer.Stop()
		u.timer = nil
	}
	if len(u.pending) == 0 {
		u.mu.Unlock()
		return
	}
	events := make([]usageEvent, 0, len(u.order))
	for _, k := range u.order {
		events = append(events, u.pending[k])
	}
	u.pending, u.order = map[string]usageEvent{}, nil
	u.lastSent = time.Now()
	u.sending.Add(1)
	u.mu.Unlock()
	go func() {
		defer u.sending.Done()
		for i := 0; i < len(events); i += usageMaxBatch {
			ctx, cancel := context.WithTimeout(context.Background(), usageTimeout)
			err := u.send(ctx, events[i:min(i+usageMaxBatch, len(events))])
			cancel()
			if err != nil {
				u.mu.Lock()
				u.pausedUntil = time.Now().Add(usagePauseOnError)
				u.mu.Unlock()
				return
			}
		}
	}()
}

// flush sends what's waiting and waits a little for it.
func (u *usageReporter) flush() {
	u.drain()
	done := make(chan struct{})
	go func() {
		u.sending.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(usageTimeout):
	}
}
