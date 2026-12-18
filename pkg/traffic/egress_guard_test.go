package traffic

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

func TestTrafficCloseReleasesProxyListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), addr)
	if err != nil {
		t.Fatalf("open traffic: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- tr.Start() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy never listened on %s: %v", addr, dialErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("close traffic: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy Start did not return after Close")
	}
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("proxy listener still bound after Close: %v", err)
	}
	_ = ln2.Close()
}

func guardReq(host string) *http.Request {
	req, _ := http.NewRequest("GET", "http://"+host+":80/path", nil)
	return req
}

// TestFailedResolveIsCachedBriefly verifies that a failing resolver is not
// called for every request during the TTL window (the black-hole-domain stall).
func TestFailedResolveIsCachedBriefly(t *testing.T) {
	var calls atomic.Int32
	tr := &Traffic{resolve: func(ctx context.Context, h string) ([]string, error) {
		calls.Add(1)
		return nil, errors.New("resolver down")
	}}
	r := guardReq("blackhole.example.com")
	if v := tr.checkEgress(r); v.Blocked {
		t.Fatal("resolve failure must not produce a blocked verdict (allow-by-default)")
	}
	tr.checkEgress(r)
	tr.checkEgress(r)
	if got := calls.Load(); got != 1 {
		t.Fatalf("resolver called %d times, want 1 (failure should be cached)", got)
	}
}

// TestSuccessfulResolveIsNeverCached is the core security invariant: a host
// that first resolves to a public IP and then rebinds to loopback must be
// blocked on the second check. Caching the "safe" first answer would miss it.
func TestSuccessfulResolveIsNeverCached(t *testing.T) {
	var calls atomic.Int32
	ips := [][]string{{"93.184.216.34"}, {"127.0.0.1"}}
	tr := &Traffic{resolve: func(ctx context.Context, h string) ([]string, error) {
		i := int(calls.Add(1) - 1)
		if i >= len(ips) {
			i = len(ips) - 1
		}
		return ips[i], nil
	}}
	r := guardReq("rebind.example.com")
	if v := tr.checkEgress(r); v.Blocked {
		t.Fatal("first (public IP) resolve should be allowed")
	}
	if v := tr.checkEgress(r); !v.Blocked {
		t.Fatal("second resolve to loopback must be BLOCKED — safe results must not be cached")
	}
	if calls.Load() != 2 {
		t.Fatalf("resolver called %d times, want 2 (success must re-resolve)", calls.Load())
	}
}

// TestFailCacheExpires checks that a failed resolution stops being cached after
// the TTL, so a recovering domain is re-resolved rather than stuck on "allow".
func TestFailCacheExpires(t *testing.T) {
	var calls atomic.Int32
	tr := &Traffic{resolve: func(ctx context.Context, h string) ([]string, error) {
		calls.Add(1)
		return nil, errors.New("down")
	}}
	r := guardReq("recover.example.com")
	tr.checkEgress(r)
	tr.checkEgress(r) // cached
	// Force-expire without waiting the full TTL.
	tr.dnsFail.Store("recover.example.com", time.Now().Add(-time.Second))
	tr.checkEgress(r)
	if got := calls.Load(); got != 2 {
		t.Fatalf("resolver called %d times, want 2 after TTL expiry", got)
	}
}

// TestSuccessfulResolveClearsFailCache verifies a success wipes a stale failure
// entry so subsequent checks resolve normally.
func TestSuccessfulResolveClearsFailCache(t *testing.T) {
	phase := int32(0)
	tr := &Traffic{resolve: func(ctx context.Context, h string) ([]string, error) {
		if atomic.LoadInt32(&phase) == 0 {
			return nil, errors.New("down")
		}
		return []string{"93.184.216.34"}, nil
	}}
	r := guardReq("flap.example.com")
	tr.checkEgress(r) // fail -> cached
	atomic.StoreInt32(&phase, 1)
	tr.checkEgress(r)                     // cached failure, no resolve
	tr.dnsFail.Delete("flap.example.com") // simulate TTL lapse
	tr.checkEgress(r)                     // success -> clears
	if _, ok := tr.dnsFail.Load("flap.example.com"); ok {
		t.Fatal("successful resolve must clear failure cache entry")
	}
	// guard config sanity: loopback with AllowLocal=false is blocked at literal layer
	if v := db.CheckSelfTarget(db.SelfProtectConfig{}, nil, nil, []string{"127.0.0.1:80"}, 80); !v.Blocked {
		t.Fatal("sanity: loopback target should be blocked")
	}
}
