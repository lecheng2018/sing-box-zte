package zx279133sec

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBatchCoalescerZeroAllocations(t *testing.T) {
	c := newBatchCoalescer(MaxBatch, func(ops []Op) (bool, error) {
		ops[0].Status = int32(ops[0].SessID)
		return true, nil
	})
	op := Op{SessID: 7}
	allocs := testing.AllocsPerRun(1000, func() {
		if err := c.Submit(&op); err != nil {
			panic(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("got %g allocations per submit, want zero", allocs)
	}
	if op.Status != 7 {
		t.Fatalf("unexpected status: %d", op.Status)
	}
}

func TestBatchCoalescerReusedResults(t *testing.T) {
	for _, maxBatch := range []int{1, 2, 8, MaxBatch} {
		t.Run(fmt.Sprint(maxBatch), func(t *testing.T) {
			wantErr := errors.New("batch failure")
			var active atomic.Int32
			var overlap atomic.Bool
			var submits atomic.Int32
			gate := make(chan struct{})
			entered := make(chan struct{})
			c := newBatchCoalescer(maxBatch, func(ops []Op) (bool, error) {
				if active.Add(1) != 1 {
					overlap.Store(true)
				}
				defer active.Add(-1)
				if submits.Add(1) == 1 {
					close(entered)
					<-gate
				}
				for i := range ops {
					ops[i].Status = int32(ops[i].SessID)
					ops[i].UserCookie = uint64(ops[i].SessID) * 17
				}
				return false, wantErr
			})
			const workers = 96
			const iterations = 20
			var wg sync.WaitGroup
			failures := make(chan error, workers)
			worker := func(id int) {
				defer wg.Done()
				for j := 0; j < iterations; j++ {
					sid := uint32(id*iterations + j + 1)
					op := Op{SessID: sid, Status: -1}
					if err := c.Submit(&op); !errors.Is(err, wantErr) {
						failures <- fmt.Errorf("session %d: error %v", sid, err)
						return
					}
					if op.Status != int32(sid) || op.UserCookie != uint64(sid)*17 {
						failures <- fmt.Errorf("session %d: wrong result %+v", sid, op)
						return
					}
				}
			}
			wg.Add(1)
			go worker(0)
			<-entered
			for id := 1; id < workers; id++ {
				wg.Add(1)
				go worker(id)
			}
			deadline := time.Now().Add(3 * time.Second)
			queued := 0
			for time.Now().Before(deadline) {
				c.mu.Lock()
				queued = len(c.pending)
				c.mu.Unlock()
				if queued == workers-1 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			close(gate)
			wg.Wait()
			close(failures)
			for err := range failures {
				t.Error(err)
			}
			if queued != workers-1 {
				t.Fatalf("only %d followers queued", queued)
			}
			if overlap.Load() {
				t.Fatal("submit callbacks overlapped")
			}
			if c.inflight || len(c.pending) != 0 {
				t.Fatal("batcher did not return to idle")
			}
		})
	}
}

func BenchmarkBatchCoalescerUncontended(b *testing.B) {
	c := newBatchCoalescer(MaxBatch, func(ops []Op) (bool, error) {
		ops[0].Status = 0
		return true, nil
	})
	op := Op{SessID: 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.Submit(&op); err != nil {
			b.Fatal(err)
		}
	}
}
