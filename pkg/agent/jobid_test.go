package agent

import (
	"strings"
	"testing"
)

// job_id 会拼进文件路径做磁盘恢复；含路径分隔符或 .. 的输入必须在恢复前被拒绝。
func TestValidJobIDRejectsTraversal(t *testing.T) {
	bad := []string{
		"", "../x", "../../etc/passwd", "job_1/../../x", `job\..\x`,
		"job_1\x00", "job 1", strings.Repeat("a", 65),
	}
	for _, id := range bad {
		if validJobID(id) {
			t.Errorf("validJobID(%q) = true, want false", id)
		}
	}
	good := []string{"job_123", "job_1700000000000000000", "Job-A_b"}
	for _, id := range good {
		if !validJobID(id) {
			t.Errorf("validJobID(%q) = false, want true", id)
		}
	}
	if got := restoreJob("../../etc/passwd", t.TempDir()); got != nil {
		t.Fatalf("restoreJob accepted traversal id: %+v", got)
	}
}
