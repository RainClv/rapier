package server

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

func TestAdaptiveBatch(t *testing.T) {
	cases := []struct {
		name    string
		elapsed time.Duration
		current int
		want    int
	}{
		{"speed up and cap", 10 * time.Millisecond, 15000, db.StorageGCMaxBatch},
		{"double fast batch", 30 * time.Millisecond, 1000, 2000},
		{"hold in band", 100 * time.Millisecond, 5000, 5000},
		{"halve slow batch", 300 * time.Millisecond, 3000, 1500},
		{"floor slow batch", 500 * time.Millisecond, 600, db.StorageGCMinBatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := adaptiveBatch(tc.elapsed, tc.current); got != tc.want {
				t.Fatalf("adaptiveBatch(%v, %d) = %d, want %d", tc.elapsed, tc.current, got, tc.want)
			}
		})
	}
}

func TestRetrySweep(t *testing.T) {
	attempts := 0
	got, elapsed, err := retrySweep(storageGCBatch, func(batch int) (int64, time.Duration, error) {
		attempts++
		if attempts < storageGCMaxRetries {
			return 0, 20 * time.Millisecond, errors.New("database is locked")
		}
		return 42, 30 * time.Millisecond, nil
	})
	if err != nil {
		t.Fatalf("retrySweep returned error: %v", err)
	}
	if got != 42 || attempts != storageGCMaxRetries || elapsed != 30*time.Millisecond {
		t.Fatalf("retrySweep = (%d, %v), attempts=%d", got, elapsed, attempts)
	}

	attempts = 0
	_, _, err = retrySweep(storageGCBatch, func(batch int) (int64, time.Duration, error) {
		attempts++
		return 0, time.Millisecond, errors.New("permanent failure")
	})
	if err == nil || attempts != storageGCMaxRetries {
		t.Fatalf("persistent failure: err=%v attempts=%d", err, attempts)
	}
}

func TestNextGCInterval(t *testing.T) {
	cases := []struct {
		name    string
		summary storageGCSummary
		ran     bool
		want    time.Duration
	}{
		{"disabled", storageGCSummary{}, false, storageGCDisabledCheck},
		{"busy by rows", storageGCSummary{LLMBodiesPruned: storageGCBusyRows}, true, storageGCBusyInterval},
		{"busy by errors", storageGCSummary{ActivityDeleted: 1, Errors: 1}, true, storageGCBusyInterval},
		{"idle", storageGCSummary{}, true, storageGCIdleInterval},
		{"normal", storageGCSummary{ActivityDeleted: 1}, true, storageGCInterval},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextGCInterval(tc.summary, tc.ran); got != tc.want {
				t.Fatalf("nextGCInterval(%+v, %v) = %v, want %v", tc.summary, tc.ran, got, tc.want)
			}
		})
	}
}

func TestSweepWithAdaptiveBatch(t *testing.T) {
	batches := []int{}
	total := int64(0)
	errs := 0
	sweepWithAdaptiveBatch(&total, &errs, func(batch int) (int64, time.Duration, error) {
		batches = append(batches, batch)
		if len(batches) < 3 {
			return int64(batch), 10 * time.Millisecond, nil
		}
		return 3, 100 * time.Millisecond, nil
	})
	if errs != 0 {
		t.Fatalf("unexpected errors: %d", errs)
	}
	wantBatches := []int{storageGCBatch, storageGCBatch * 2, db.StorageGCMaxBatch}
	if len(batches) != len(wantBatches) {
		t.Fatalf("batches=%v, want %v", batches, wantBatches)
	}
	for i := range wantBatches {
		if batches[i] != wantBatches[i] {
			t.Fatalf("batches=%v, want %v", batches, wantBatches)
		}
	}
	wantTotal := int64(storageGCBatch + storageGCBatch*2 + 3)
	if total != wantTotal {
		t.Fatalf("total=%d, want %d", total, wantTotal)
	}
}

func TestStorageGCSummaryJSONRoundTrip(t *testing.T) {
	want := storageGCSummary{
		At:                 time.Unix(1765969200, 0).UTC(),
		LLMBodyDays:        14,
		TrafficIndexDays:   30,
		ActivityDays:       30,
		LLMBodiesPruned:    120,
		TrafficIndexPruned: 340,
		ActivityDeleted:    56,
		Errors:             0,
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got storageGCSummary
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.At.Unix() != want.At.Unix() || got.LLMBodiesPruned != want.LLMBodiesPruned ||
		got.TrafficIndexPruned != want.TrafficIndexPruned || got.ActivityDeleted != want.ActivityDeleted {
		t.Fatalf("round trip mismatch: got=%+v want=%+v", got, want)
	}
}
