// 只读诊断：连真库，列在途任务，逐条跑 BuildPostExChain 并核验阶段门槛/原始数据。
// 不写任何业务表。用法：go run ./.audit/chain_audit
package main

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/report"
)

func main() {
	dsn, src, err := db.DSN()
	if err != nil {
		fmt.Println("DSN error:", err)
		os.Exit(1)
	}
	d, err := db.Open(dsn)
	if err != nil {
		fmt.Println("open error:", err)
		os.Exit(1)
	}
	defer d.Close()
	fmt.Printf("DSN source: %s\nnow: %s\n\n", src, time.Now().Format(time.RFC3339))

	// 历史值：能力已恒开启，DB 里的旧 postex_enabled 不再参与门控，仅作参考
	var enabled string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='postex_enabled'`).Scan(&enabled); err != nil {
		enabled = "(未设置)"
	}
	fmt.Printf("postex_enabled(历史值,不参与门控) = %s\n\n", enabled)

	type task struct {
		id, expID            int64
		name                 string
		status               string
		authzStart, authzEnd sql.NullTime
		created              time.Time
	}
	rows, err := d.Query(`SELECT id, exploration_id, name, status, authz_window_start, authz_window_end, created_at
FROM tasks WHERE deleted_at IS NULL AND status IN ('created','running','paused')
ORDER BY id DESC LIMIT 40`)
	if err != nil {
		fmt.Println("query tasks:", err)
		os.Exit(1)
	}
	var tasks []task
	for rows.Next() {
		var t task
		if err := rows.Scan(&t.id, &t.expID, &t.name, &t.status, &t.authzStart, &t.authzEnd, &t.created); err == nil {
			tasks = append(tasks, t)
		}
	}
	rows.Close()
	fmt.Printf("在途任务(created/running/paused): %d 条\n", len(tasks))
	for _, t := range tasks {
		aw := "无"
		if t.authzStart.Valid || t.authzEnd.Valid {
			aw = fmt.Sprintf("%s ~ %s", nt(t.authzStart), nt(t.authzEnd))
		}
		fmt.Printf("  task#%d exp#%d status=%s authz=[%s] name=%q\n", t.id, t.expID, t.status, aw, trunc(t.name, 48))
	}
	fmt.Println()

	for _, t := range tasks {
		auditTask(d, t.id, t.expID, t.name, t.status)
	}
}

func auditTask(d *db.DB, taskID, expID int64, name, status string) {
	fmt.Printf("========== task#%d (exp#%d, %s) %q ==========\n", taskID, expID, status, trunc(name, 40))

	// 四表计数
	type c struct{ sessions, footholds, creds, loot, artifacts int }
	var cnt c
	d.QueryRow(`SELECT
 (SELECT count(*) FROM postex_sessions WHERE task_id=$1),
 (SELECT count(*) FROM postex_footholds WHERE task_id=$1),
 (SELECT count(*) FROM postex_credentials WHERE task_id=$1),
 (SELECT count(*) FROM postex_loot WHERE task_id=$1),
 (SELECT count(*) FROM postex_artifacts WHERE task_id=$1)`, taskID).Scan(
		&cnt.sessions, &cnt.footholds, &cnt.creds, &cnt.loot, &cnt.artifacts)
	fmt.Printf("四表: sessions=%d footholds=%d creds=%d loot=%d artifacts=%d\n",
		cnt.sessions, cnt.footholds, cnt.creds, cnt.loot, cnt.artifacts)

	// 工件 phase 分布 + 绑定
	pa, err := d.Query(`SELECT id, kind, COALESCE(provenance->>'phase',''), COALESCE(provenance->>'intent','0'), output_sha256
FROM postex_artifacts WHERE task_id=$1 ORDER BY id`, taskID)
	if err == nil {
		for pa.Next() {
			var id int64
			var kind, phase, intent, sha string
			pa.Scan(&id, &kind, &phase, &intent, &sha)
			var proof int
			d.QueryRow(`SELECT count(*) FROM finding_postex_bindings WHERE artifact_id=$1 AND role IN ('proof','verification')`, id).Scan(&proof)
			fmt.Printf("  artifact#%d kind=%s phase=%q intent=%s proofBindings=%d sha=%s\n", id, kind, phase, intent, proof, short(sha))
		}
		pa.Close()
	}

	// fact 分布
	fa, err := d.Query(`SELECT id, payload::json->>'phase', payload::json->>'confidence', payload::json->>'summary'
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='confirmed' ORDER BY id`, expID)
	if err == nil {
		facts := 0
		for fa.Next() {
			var id int64
			var phase, conf, summary sql.NullString
			fa.Scan(&id, &phase, &conf, &summary)
			facts++
			fmt.Printf("  fact#%d phase=%q conf=%q summary=%q\n", id, ns(phase), ns(conf), trunc(ns(summary), 56))
		}
		fa.Close()
		if facts == 0 {
			fmt.Println("  facts: (无 confirmed fact)")
		}
	}

	// 入口资产
	var entryMethod, entryURL sql.NullString
	e := d.QueryRow(`SELECT method, url FROM assets a WHERE a.type='endpoint' AND $1 = ANY(a.task_ids) ORDER BY a.id LIMIT 1`, taskID).Scan(&entryMethod, &entryURL)
	if e == nil {
		fmt.Printf("  entry asset: %s %s\n", ns(entryMethod), trunc(ns(entryURL), 60))
	} else {
		fmt.Printf("  entry asset: (无)\n")
	}

	// 攻击链
	nodes, err := report.BuildPostExChain(d, taskID)
	if err != nil {
		fmt.Println("  chain ERROR:", err)
		return
	}
	fmt.Println("  --- 攻击链 ---")
	for i, n := range nodes {
		src := n.Source
		if src == "" {
			src = "-"
		}
		extra := ""
		if n.ArtifactID != 0 {
			extra = fmt.Sprintf(" art#%d", n.ArtifactID)
		}
		if n.FactID != 0 {
			extra += fmt.Sprintf(" fact#%d", n.FactID)
		}
		note := trunc(n.Note, 54)
		fmt.Printf("   %d %-12s %-10s src=%-8s%s %s\n", i, n.Step, n.Verification, src, extra, note)
	}
	fmt.Println()
}

func ns(v sql.NullString) string {
	if v.Valid {
		return v.String
	}
	return ""
}
func nt(v sql.NullTime) string {
	if v.Valid {
		return v.Time.Format(time.RFC3339)
	}
	return "null"
}
func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
func trunc(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
