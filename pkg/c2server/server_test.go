package c2server

import (
	"strings"
	"testing"
)

// safeFileID 必须把来自网络信封的 beacon_id 收敛为安全文件名：
// 路径分隔符、..、空串都不能穿透 outputs 目录。
func TestSafeFileID(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"B-abc123", "B-abc123"},
		{"../../etc/passwd", "______etc_passwd"},
		{"a/b\\c", "a_b_c"},
		{"", ""},
	}
	for _, c := range cases {
		got := safeFileID(c.in)
		if strings.ContainsAny(got, `/\`) || strings.Contains(got, "..") {
			t.Errorf("safeFileID(%q) = %q still contains path metacharacters", c.in, got)
		}
		if len(got) == 0 || len(got) > 64 {
			t.Errorf("safeFileID(%q) = %q length out of range", c.in, got)
		}
		if c.want != "" && got != c.want {
			t.Errorf("safeFileID(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// writeOutput 的落盘路径必须始终留在 outputs 目录内。
func TestWriteOutputStaysInsideOutputs(t *testing.T) {
	s := New(nil, t.TempDir())
	p := s.writeOutput("../../escape", 7, "out")
	if strings.Contains(p, "..") {
		t.Fatalf("writeOutput escaped outputs dir: %q", p)
	}
	if !strings.Contains(p, "/c2/outputs/") {
		t.Fatalf("writeOutput path not under outputs: %q", p)
	}
}

// 客户端自带的 beacon_id 必须字符安全、限长且不能是路径形态。
func TestValidBeaconID(t *testing.T) {
	bad := []string{"", ".", "..", "../x", "a/b", `a\b`, "a..b", strings.Repeat("a", 65), "a b", "a\x00b"}
	for _, id := range bad {
		if validBeaconID(id) {
			t.Errorf("validBeaconID(%q) = true, want false", id)
		}
	}
	for _, id := range []string{"B-abc123", "beacon_01", "b.1"} {
		if !validBeaconID(id) {
			t.Errorf("validBeaconID(%q) = false, want true", id)
		}
	}
}
