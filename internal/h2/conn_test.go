package h2

import (
	"sync"
	"testing"
)

// Needs -race: a late frame must not touch a stream already released and reused.
func TestLateFramesSkipReleasedStream(_ *testing.T) {
	c := &Conn{streams: make(map[uint32]*Stream)}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				c.HandleWindowUpdate(1, 1)
				c.applyInitialWindow(c.Send.InitialStreamWindow() + 1)
				c.HandleInboundData(1, nil, 0, true)
				c.HandleRSTStream(1)
			}
		}
	})
	for range 20000 {
		s := Acquire(1, c, DefaultInitialWindow)
		c.AddStream(s)
		c.RemoveStream(1)
		Release(s)
	}
	close(stop)
	wg.Wait()
}

// A submit cut short by writer death must not pool a channel the dying
// writer can still send to: the next submit on any conn would read it.
func TestSubmitDoesNotPoolChannelOwnedByDeadWriter(t *testing.T) {
	for range 200 {
		c := &Conn{writeQ: make(chan *writeIntent, 1), writeDeadCh: make(chan struct{})}
		c.writeErr = ErrConnClosed
		close(c.writeDeadCh)
		if err := c.submit(acquireIntent()); err == nil {
			t.Fatal("submit on a dead writer returned nil")
		}
		// The dead writer's drain answers the intent it finds queued.
		select {
		case intent := <-c.writeQ:
			intent.done <- ErrConnClosed
		default:
		}
		var taken []chan error
		for range 4 {
			done, _ := donePool.Get().(chan error)
			if len(done) != 0 {
				t.Fatal("pooled done channel holds a stale result")
			}
			taken = append(taken, done)
		}
		for _, done := range taken {
			donePool.Put(done)
		}
	}
}
