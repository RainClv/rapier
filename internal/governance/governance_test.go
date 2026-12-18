package governance

import (
	"sync"
	"testing"
)

func TestNormalizeAutonomy(t *testing.T) {
	cases := []struct {
		in   string
		want Autonomy
	}{
		{"manual", AutonomyManual},
		{" MANUAL ", AutonomyManual},
		{"Manual", AutonomyManual},
		{"smart", AutonomySmart},
		{"autonomous", AutonomyAutonomous},
		{"AUTONOMOUS", AutonomyAutonomous},
		{"", AutonomySmart},
		{"bogus", AutonomySmart},
	}
	for _, c := range cases {
		if got := NormalizeAutonomy(c.in); got != c.want {
			t.Errorf("NormalizeAutonomy(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeVerdict(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"allow", "allow", true},
		{" ALLOW ", "allow", true},
		{"Allow", "allow", true},
		{"ask", "ask", true},
		{"deny", "deny", true},
		{"DENY", "deny", true},
		{"", "", false},
		{"maybe", "", false},
		{"allow\n", "allow", true},
	}
	for _, c := range cases {
		got, ok := NormalizeVerdict(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("NormalizeVerdict(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestAskDecision(t *testing.T) {
	cases := []struct {
		name        string
		level       Autonomy
		highRisk    bool
		novel       bool
		fatigueHits int
		want        bool
	}{
		{"manual low risk", AutonomyManual, false, false, 0, false},
		{"manual high risk", AutonomyManual, true, false, 0, true},
		{"smart high risk novel", AutonomySmart, true, true, 0, true},
		{"smart high risk not novel", AutonomySmart, true, false, 0, false},
		{"smart fatigue", AutonomySmart, false, false, FatigueThreshold, true},
		{"smart fatigue+1", AutonomySmart, false, false, FatigueThreshold + 1, true},
		{"autonomous no fatigue", AutonomyAutonomous, true, true, 0, false},
		{"autonomous fatigue", AutonomyAutonomous, false, false, FatigueThreshold, true},
	}
	for _, c := range cases {
		if got := AskDecision(c.level, c.highRisk, c.novel, c.fatigueHits); got != c.want {
			t.Errorf("%s: AskDecision(%q,%v,%v,%d) = %v, want %v",
				c.name, c.level, c.highRisk, c.novel, c.fatigueHits, got, c.want)
		}
	}
}

func TestInScopeTarget(t *testing.T) {
	cases := []struct {
		target string
		scope  []string
		want   bool
	}{
		{"gognj2dm.aqlab.cn", []string{"aqlab.cn"}, true},
		{"aqlab.cn", []string{"aqlab.cn"}, true},
		{"aqlab.cn", []string{"gognj2dm.aqlab.cn"}, false}, // 父域不在子域条目内
		{"10.0.0.5", []string{"10.0.0.0/24"}, true},
		{"10.0.1.5", []string{"10.0.0.0/24"}, false},
		{"10.0.0.5", []string{"aqlab.cn"}, false}, // IP 不对域名条目
		{"api.example.com:8080", []string{"example.com"}, true},
		{"198.18.11.68", []string{"198.18.0.0/16"}, true},
		{"", []string{"aqlab.cn"}, false},
		{"evil.com", nil, false},
		{"[::1]:80", []string{"::1"}, true},
	}
	for _, c := range cases {
		if got := InScopeTarget(c.target, c.scope); got != c.want {
			t.Errorf("InScopeTarget(%q, %v) = %v, want %v", c.target, c.scope, got, c.want)
		}
	}
}

func TestScopeHost(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{"curl -s https://gognj2dm.aqlab.cn/index.php?id=1", "gognj2dm.aqlab.cn"},
		{"nmap -Pn 59.63.166.70 -p 80", "59.63.166.70"},
		{"curl http://127.0.0.1:8080/", "127.0.0.1"},
		{"cat /etc/passwd", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := ScopeHost(c.cmd); got != c.want {
			t.Errorf("ScopeHost(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}

func TestFatigueTracker(t *testing.T) {
	ft := NewFatigueTracker()
	if got := ft.Hits("task1:Bash"); got != 0 {
		t.Fatalf("initial Hits = %d, want 0", got)
	}
	for i := 0; i < 5; i++ {
		ft.Record("task1:Bash", 1)
	}
	if got := ft.Hits("task1:Bash"); got != 5 {
		t.Fatalf("Hits after 5 records = %d, want 5", got)
	}
	// 不同 key 互不影响。
	if got := ft.Hits("task2:Bash"); got != 0 {
		t.Fatalf("task2 Hits = %d, want 0", got)
	}
	ft.Record("task1:Bash", -1)
	if got := ft.Hits("task1:Bash"); got != 0 {
		t.Fatalf("Hits after reset = %d, want 0", got)
	}
	ft.Reset()
	if got := ft.Hits("task1:Bash"); got != 0 {
		t.Fatalf("Hits after Reset = %d, want 0", got)
	}
}

func TestFatigueTrackerConcurrent(t *testing.T) {
	ft := NewFatigueTracker()
	const n = 1000
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			ft.Record("k", 1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			ft.Record("k", 1)
		}
	}()
	wg.Wait()
	if got := ft.Hits("k"); got != 2*n {
		t.Fatalf("concurrent Hits = %d, want %d", got, 2*n)
	}
}
