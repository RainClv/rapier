package transcript

import (
	"fmt"
	"sync"
	"testing"

	"github.com/RainClv/rapier/internal/norma/llm"
)

func TestWriterRollbackTruncatesOwnRecords(t *testing.T) {
	store := NewStore(t.TempDir())
	w := store.NewWriter("s1", "")
	w.RecordMessage(llm.UserText("prior"), llm.Usage{})
	snap := w.Snapshot()
	w.RecordMessage(llm.UserText("aborted"), llm.Usage{})
	w.Rollback(snap)

	recs, err := store.Load(store.MainPath("s1"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(recs) != 1 || recs[0].Message.Text() != "prior" {
		t.Fatalf("got %d records after rollback: %+v", len(recs), recs)
	}
	// Chain pointer restored: next write parents on the prior record.
	w.RecordMessage(llm.UserText("next"), llm.Usage{})
	recs, _ = store.Load(store.MainPath("s1"))
	if len(recs) != 2 || recs[1].ParentUUID != recs[0].UUID {
		t.Fatalf("parent link after rollback = %q, want %q", recs[1].ParentUUID, recs[0].UUID)
	}
}

func TestWriterRollbackRemovesFileItCreated(t *testing.T) {
	store := NewStore(t.TempDir())
	w := store.NewWriter("s2", "")
	snap := w.Snapshot()
	w.RecordMessage(llm.UserText("aborted"), llm.Usage{})
	w.Rollback(snap)

	recs, err := store.Load(store.MainPath("s2"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("file created by aborted turn survived rollback: %+v", recs)
	}
}

func TestWriterRollbackLeavesExternalAppendIntact(t *testing.T) {
	store := NewStore(t.TempDir())
	w := store.NewWriter("s3", "")
	w.RecordMessage(llm.UserText("prior"), llm.Usage{})
	snap := w.Snapshot()
	w.RecordMessage(llm.UserText("aborted"), llm.Usage{})

	// Another writer appends to the same transcript while the turn is in
	// flight (e.g. goal_event_inject). Rollback must not truncate that record.
	ext := store.ResumeWriter("s3", "")
	ext.RecordMessage(llm.UserText("external"), llm.Usage{})

	w.Rollback(snap)
	recs, err := store.Load(store.MainPath("s3"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("want prior + external only, got %d records %+v", len(recs), recs)
	}
	last := recs[len(recs)-1].Message.Text()
	if last != "external" {
		t.Fatalf("last record = %q, want external", last)
	}
	if recs[1].ParentUUID != recs[0].UUID {
		t.Fatalf("external record not re-parented to prior: parent=%q want %q", recs[1].ParentUUID, recs[0].UUID)
	}
}

func TestWriterRollbackWithStaleOffsetKeepsUnmarkedRecords(t *testing.T) {
	store := NewStore(t.TempDir())
	seed := store.NewWriter("s4", "")
	seed.RecordMessage(llm.UserText("preexisting"), llm.Usage{})

	w := store.ResumeWriter("s4", "")
	snap := w.Snapshot()
	// A stale offset before the file had content must still leave the
	// unmarked pre-existing record intact (it is treated as external).
	snap.offset = 0
	w.RecordMessage(llm.UserText("aborted"), llm.Usage{})
	w.Rollback(snap)

	recs, _ := store.Load(store.MainPath("s4"))
	if len(recs) != 1 || recs[0].Message.Text() != "preexisting" {
		t.Fatalf("stale offset rollback lost unmarked record: %+v", recs)
	}
}

func TestWriterRollbackDropsOwnRecordsBeforeExternalTail(t *testing.T) {
	store := NewStore(t.TempDir())
	w := store.NewWriter("s5", "")
	w.RecordMessage(llm.UserText("prior"), llm.Usage{})
	snap := w.Snapshot()
	w.RecordMessage(llm.UserText("own-1"), llm.Usage{})
	ext := store.ResumeWriter("s5", "")
	ext.RecordMessage(llm.UserText("external-1"), llm.Usage{})
	w.RecordMessage(llm.UserText("own-2"), llm.Usage{})

	w.Rollback(snap)
	recs, err := store.Load(store.MainPath("s5"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(recs) != 2 || recs[0].Message.Text() != "prior" || recs[1].Message.Text() != "external-1" {
		t.Fatalf("want prior + external-1, got %+v", recs)
	}
	if recs[1].ParentUUID != recs[0].UUID {
		t.Fatalf("external-1 parent = %q, want %q", recs[1].ParentUUID, recs[0].UUID)
	}
	// The writer's next record must chain after the surviving tail, not the
	// rolled-back own record.
	w.RecordMessage(llm.UserText("next"), llm.Usage{})
	recs, _ = store.Load(store.MainPath("s5"))
	if len(recs) != 3 || recs[2].ParentUUID != recs[1].UUID {
		t.Fatalf("next record parent = %q, want %q", recs[2].ParentUUID, recs[1].UUID)
	}
}

// TestWriterRollbackConcurrentExternalWrites interleaves rollback with a
// second writer appending to the same transcript. Every external record must
// survive and every own record appended after the snapshot must be gone,
// regardless of how the two writers' appends interleave. Run with -race to
// also check that the rollback/write locking is data-race free.
func TestWriterRollbackConcurrentExternalWrites(t *testing.T) {
	store := NewStore(t.TempDir())
	w := store.NewWriter("s6", "")
	w.RecordMessage(llm.UserText("prior"), llm.Usage{})
	snap := w.Snapshot()
	chainAfter := w.last

	const n = 50
	ext := store.ResumeWriter("s6", chainAfter)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			ext.RecordMessage(llm.UserText(fmt.Sprintf("external-%d", i)), llm.Usage{})
		}
	}()

	for i := 0; i < n; i++ {
		w.RecordMessage(llm.UserText(fmt.Sprintf("own-%d", i)), llm.Usage{})
	}
	w.Rollback(snap)
	wg.Wait()

	recs, err := store.Load(store.MainPath("s6"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	extCount, ownCount := 0, 0
	for _, r := range recs {
		txt := r.Message.Text()
		switch {
		case txt == "prior":
		case len(txt) >= 8 && txt[:8] == "external":
			extCount++
		case len(txt) >= 4 && txt[:4] == "own-":
			ownCount++
		default:
			t.Fatalf("unexpected record %q", txt)
		}
	}
	if extCount != n {
		t.Fatalf("external records after rollback = %d, want %d", extCount, n)
	}
	if ownCount != 0 {
		t.Fatalf("own records survived rollback: %d", ownCount)
	}
	if recs[0].Message.Text() != "prior" {
		t.Fatalf("first record = %q, want prior", recs[0].Message.Text())
	}
}
