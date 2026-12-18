package server

import (
	"sync"
	"testing"
)

// TestAuthzWindowSnapshotIsCoherent checks that concurrent writers updating the
// window through updateLifecycle never expose a torn (start,end) pair to readers
// via AuthzWindow. Regression for the unguarded field reads that let a safety
// check observe start from one update and end from another.
func TestAuthzWindowSnapshotIsCoherent(t *testing.T) {
	task := &Task{}
	var wg sync.WaitGroup
	const rounds = 20000

	// Writer alternates between two coherent windows: (100,200) and (300,400).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			start, end := int64(100), int64(200)
			if i%2 == 1 {
				start, end = 300, 400
			}
			task.updateLifecycle(func(s *taskLifecycleState) {
				s.AuthzWindowStart, s.AuthzWindowEnd = start, end
			})
		}
	}()

	const readers = 4
	errCh := make(chan string, readers)
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				start, end := task.AuthzWindow()
				coherent := (start == 100 && end == 200) ||
					(start == 300 && end == 400) ||
					(start == 0 && end == 0) // before the first write
				if !coherent {
					errCh <- "torn window: start/end inconsistent"
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}
}
