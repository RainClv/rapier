package agent

// P7-2：机械证据重放——零 LLM 出 verdict。
//
// 缺口：db/finding_retests.go 的复测是「开一个 retester agent 再跑一轮」——花 LLM、
// 口径还会漂移（同一个漏洞两次复测可能给出不同结论）。而机械重放只需要一个动作：
// 把 finding 绑定的那条请求原样再发一次，比对 status 与响应体哈希。
//
// 基础件本来都在：流量库存了完整原始请求（req_head + body）、http_request 给了
// body_sha256、P5-3 的 evidence_signal 把 finding 和 traffic_id 绑在一起。缺的
// 只是这一层编排。本文件补它，不新增存储、不改 finding 状态机。
//
// 设计取舍：
//   - verdict 不只有「复现/未复现」两档。响应体带时间戳、CSRF token 的目标每次
//     都不同，若按哈希不等就判「未复现」，会把真漏洞判死。所以拆成四档：
//     reproduced（同状态+同体）/ changed（同状态、体不同）/ differs（状态不同）/ error。
//   - 重放走与探测同一条通路（recording 代理 + 自保护拨号守卫），重放本身也留痕。
//   - 只比「绑定的那条请求」，不扩张、不猜别的主机。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"

	"github.com/RainClv/rapier/pkg/db"
)

// ReplayRequest 是宿主从流量库还原出的一条已绑定原始请求。
// ReqHead 是录制时的「首行 + 头行」原文（不含 body），Body 是原始请求体。
type ReplayRequest struct {
	TrafficID  string `json:"traffic_id"`
	Role       string `json:"role,omitempty"`
	Note       string `json:"note,omitempty"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ReqHead    string `json:"req_head,omitempty"`
	Body       []byte `json:"-"`
	Status     int    `json:"status"`
	RespSHA256 string `json:"resp_sha256"`
	RespLen    int64  `json:"resp_len"`
}

// EvidenceReplay 由宿主注入：按 finding id 取回其绑定的原始请求（按复现顺序）。
// 未注入时 replay_finding_evidence 报「未启用」；返回空切片表示该 finding 没有绑定流量。
type EvidenceReplay interface {
	ReplayRequests(ctx context.Context, findingID int64) ([]ReplayRequest, error)
}

func (t *ToolSet) SetEvidenceReplay(r EvidenceReplay) { t.evidenceReplay = r }
func (w *Worker) SetEvidenceReplay(r EvidenceReplay)  { w.evidenceReplay = r }

// 重放的四种判定。注意 changed 不等于「漏洞不存在」——动态内容会让哈希每次都变。
const (
	replayReproduced = "reproduced" // 状态码与响应体哈希都一致
	replayChanged    = "changed"    // 状态码一致、响应体不同（可能只是动态内容）
	replayDiffers    = "differs"    // 状态码不同（命中条件可能已变化）
	replayError      = "error"      // 请求本身失败（连接/超时/被拦）
)

// replayRespLimit 单次重放最多读的响应字节，防止异常大响应打爆内存。
const replayRespLimit = 32 << 20

type replayItem struct {
	TrafficID   string `json:"traffic_id"`
	Role        string `json:"role,omitempty"`
	Note        string `json:"note,omitempty"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Verdict     string `json:"verdict"`
	WantStatus  int    `json:"want_status"`
	GotStatus   int    `json:"got_status,omitempty"`
	WantSHA     string `json:"want_sha256,omitempty"`
	GotSHA      string `json:"got_sha256,omitempty"`
	WantLen     int64  `json:"want_len,omitempty"` // R22：录制时响应长度，算式减数（此前从 ReplayRequest 传来却未落到 item）
	GotLen      int64  `json:"got_len,omitempty"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	BodyPreview string `json:"body_preview,omitempty"`
	Error       string `json:"error,omitempty"`
	// R22：零推理算式原文。写入 evidence 时逐字引用，数值不要改写。
	Computable *computableEvidence `json:"computable,omitempty"`
}

// temporalSnapshot 是一次重放的最小时间断面（R23 加固）。
// Date 只作「服务是否还活着」的信号，不计入状态漂移：蜜罐也会正常吐 Date，
// 把它算成漂移会把假房间误判成真。真正的判据是状态字段——状态码、响应体、
// ETag、Last-Modified。
type temporalSnapshot struct {
	Status       int    `json:"status"`
	SHA256       string `json:"sha256"`
	Len          int64  `json:"len"`
	Date         string `json:"date,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	ETag         string `json:"etag,omitempty"`
}

// temporalSample 是同一条请求在间隔前后的两个断面与机械 diff。
type temporalSample struct {
	TrafficID   string           `json:"traffic_id"`
	URL         string           `json:"url"`
	First       temporalSnapshot `json:"first"`
	Second      temporalSnapshot `json:"second"`
	Changed     []string         `json:"changed_fields"`
	DateChanged bool             `json:"date_changed"`
	Error       string           `json:"error,omitempty"`
}

// parseReqHead 把录制下来的「首行 + 头行」拆成头表。首行（request line）跳过。
func parseReqHead(head string) map[string]string {
	out := map[string]string{}
	lines := strings.Split(head, "\n")
	if len(lines) <= 1 {
		return out
	}
	for _, ln := range lines[1:] {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue
		}
		i := strings.Index(ln, ":")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:i])
		v := strings.TrimSpace(ln[i+1:])
		if k == "" {
			continue
		}
		out[k] = v
	}
	return out
}

// buildReplayRequest 按录制的原文重建请求。Host 与 Content-Length 交给 Go 处理：
// 前者必须走 req.Host（Header 里设无效），后者由 Request 计算，手设反而可能不一致。
func buildReplayRequest(ctx context.Context, r ReplayRequest) (*http.Request, error) {
	rawURL := strings.TrimSpace(r.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("流量缺少 URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("URL 不是合法的 http/https 地址：%q", rawURL)
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败：%v", err)
	}
	for k, v := range parseReqHead(r.ReqHead) {
		switch http.CanonicalHeaderKey(k) {
		case "Host":
			req.Host = v
			continue
		case "Content-Length":
			continue
		}
		req.Header.Set(k, v)
	}
	return req, nil
}

// replayOne 重发一条请求并给出判定。
// snap 可选：把这一跳的状态断面写到调用方（R23 跨时间一致性）。
func (t *ToolSet) replayOne(ctx context.Context, r ReplayRequest, timeout time.Duration, snap ...*temporalSnapshot) replayItem {
	it := replayItem{
		TrafficID:  r.TrafficID,
		Role:       r.Role,
		Note:       r.Note,
		Method:     strings.ToUpper(strings.TrimSpace(r.Method)),
		URL:        r.URL,
		WantStatus: r.Status,
		WantSHA:    r.RespSHA256,
		WantLen:    r.RespLen,
	}
	// 静态自保护：与 http_request 同一道闸，避免重放被利用去打本机/平台端口。
	// 用 t.selfProtectConfig()（带任务 allow 集合），不能用 LoadSelfProtectConfig()：
	// 任务靠 allow 规则放行本地靶场（全局开关关闭）时，后者会让 replay 全部被拒，
	// verify_control_differential / replay_finding_evidence 永远 inconclusive，
	// finding 无法升 verified——真实靶场测试已观察到。
	if v := db.CheckSelfTarget(t.selfProtectConfig(), nil, nil, []string{r.URL}); v.Blocked {
		it.Verdict = replayError
		it.Error = "拒绝访问：" + v.Reason
		return it
	}
	req, err := buildReplayRequest(ctx, r)
	if err != nil {
		it.Verdict = replayError
		it.Error = err.Error()
		return it
	}
	client, err := t.domainClient()
	if err != nil {
		it.Verdict = replayError
		it.Error = err.Error()
		return it
	}
	if timeout > 0 {
		client.Timeout = timeout
	}
	// 关掉自动压缩：开着的话 Go 会自己加 Accept-Encoding: gzip 并解压响应，
	// 算出的哈希跟录制时的原始字节对不上，每个 HTTP 响应都会被误判 changed。
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.DisableCompression = true
	}
	// 单跳：录制的是单条 exchange，跟随重定向会拿到录制里不存在的下一跳。
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	start := time.Now()
	resp, err := client.Do(req)
	it.ElapsedMS = time.Since(start).Milliseconds()
	if err != nil {
		it.Verdict = replayError
		it.Error = "请求失败：" + err.Error()
		return it
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, replayRespLimit))
	if err != nil {
		it.Verdict = replayError
		it.Error = "读取响应失败：" + err.Error()
		return it
	}
	sum := sha256.Sum256(raw)
	it.GotStatus = resp.StatusCode
	it.GotSHA = hex.EncodeToString(sum[:])
	it.GotLen = int64(len(raw))
	if len(snap) > 0 && snap[0] != nil {
		*snap[0] = temporalSnapshot{
			Status:       resp.StatusCode,
			SHA256:       it.GotSHA,
			Len:          it.GotLen,
			Date:         resp.Header.Get("Date"),
			LastModified: resp.Header.Get("Last-Modified"),
			ETag:         resp.Header.Get("ETag"),
		}
	}
	if len(raw) > 0 {
		it.BodyPreview = truncateUTF8Safe(string(raw), 400)
	}
	switch {
	case r.Status != 0 && resp.StatusCode != r.Status:
		it.Verdict = replayDiffers
	case r.RespSHA256 != "" && it.GotSHA != r.RespSHA256:
		it.Verdict = replayChanged
	default:
		it.Verdict = replayReproduced
	}
	it.Computable = replayComputable(it)
	return it
}

// temporalConsistency 把同一批请求隔一段时间再发一次，机械比对状态断面。
// 它只回答「这条证据有没有时间维度」，**不回答是不是蜜罐**——frozen 不等于蜜罐，
// 静态真实页面也会 frozen；它只说明不能单凭这一条把结果升到 L2。
const temporalMaxSamples = 3

func (t *ToolSet) temporalConsistency(ctx context.Context, reqs []ReplayRequest, items []replayItem,
	first []temporalSnapshot, timeout time.Duration, gap int) (map[string]any, error) {

	idxs := make([]int, 0, temporalMaxSamples)
	for i := range items {
		if items[i].Verdict != replayError && len(idxs) < temporalMaxSamples {
			idxs = append(idxs, i)
		}
	}
	if len(idxs) == 0 {
		return nil, fmt.Errorf("没有可复放的证据（全部重放失败），跨时间比对无从谈起")
	}
	timer := time.NewTimer(time.Duration(gap) * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return nil, fmt.Errorf("跨时间等待被取消：%v", ctx.Err())
	}
	actualStart := time.Now()
	samples := make([]temporalSample, 0, len(idxs))
	nDrift, nFrozen, nErr := 0, 0, 0
	for _, i := range idxs {
		var secondSnap temporalSnapshot
		again := t.replayOne(ctx, reqs[i], timeout, &secondSnap)
		s := temporalSample{
			TrafficID:   reqs[i].TrafficID,
			URL:         reqs[i].URL,
			First:       first[i],
			Second:      secondSnap,
			DateChanged: first[i].Date != secondSnap.Date,
			Changed:     []string{},
		}
		if again.Verdict == replayError {
			s.Error = again.Error
			nErr++
		} else {
			add := func(name string, want, got string) {
				if want != got {
					s.Changed = append(s.Changed, name)
				}
			}
			if s.First.Status != s.Second.Status {
				s.Changed = append(s.Changed, "status")
			}
			add("sha256", s.First.SHA256, s.Second.SHA256)
			if s.First.Len != s.Second.Len {
				s.Changed = append(s.Changed, "len")
			}
			add("etag", s.First.ETag, s.Second.ETag)
			add("last_modified", s.First.LastModified, s.Second.LastModified)
			if len(s.Changed) > 0 {
				nDrift++
			} else {
				nFrozen++
			}
		}
		samples = append(samples, s)
	}
	verdict := "frozen"
	switch {
	case nErr > 0:
		verdict = "inconclusive"
	case nDrift > 0:
		verdict = "drift"
	}
	note := "间隔两次的状态码/响应体/ETag/Last-Modified 全一致：这条证据没有时间维度，不能单凭它把结果升到 L2；换独立入口或制造可观测副作用后再验。frozen 不等于蜜罐，只说明本条证据不足以独立证明"
	if verdict == "drift" {
		note = "同一条证据在间隔后出现了独立变化（见 changed_fields），具备时间维度；仍需按 playbook 判真假与影响级别，drift 不等于已证明"
	} else if verdict == "inconclusive" {
		note = "有样本在第二次重放时失败；先确认目标可达与会话有效，不要把失败当成时间维度缺失"
	}
	// 算式只用代码观测到的数值；Date 明确标注为存活信号、不参与漂移判定。
	lines := []string{fmt.Sprintf("gap_seconds=%d（等待由代码计时）；第二次重放共耗时 %dms", gap, time.Since(actualStart).Milliseconds())}
	fields := []string{"gap_seconds"}
	for i, s := range samples {
		eq := "="
		if s.First.SHA256 != s.Second.SHA256 {
			eq = "≠"
		}
		lines = append(lines, fmt.Sprintf("sample[%d] Δlen=%s (%d−%d)；sha256前12位 %s %s %s；changed=%v；date_changed=%t(仅存活信号)",
			i+1, signedDelta(s.Second.Len-s.First.Len), s.Second.Len, s.First.Len,
			hashPrefix(s.First.SHA256), eq, hashPrefix(s.Second.SHA256), s.Changed, s.DateChanged))
		fields = append(fields, "first.len", "second.len", "first.sha256", "second.sha256", "changed_fields", "date_changed")
	}
	lines = append(lines, fmt.Sprintf("判定=%s（drift=%d / frozen=%d / error=%d）", verdict, nDrift, nFrozen, nErr))
	return map[string]any{
		"verdict":        verdict,
		"gap_seconds":    gap,
		"samples":        samples,
		"counts":         map[string]int{"drift": nDrift, "frozen": nFrozen, "error": nErr},
		"note":           note,
		"computable":     &computableEvidence{Arithmetic: lines, Fields: fields, Basis: computableBasis},
		"sample_limited": len(idxs) == temporalMaxSamples,
	}, nil
}

// replayFindingEvidence 工具：把 finding 绑定的请求机械重发，零 LLM 给出复现判定。
func (t *ToolSet) replayFindingEvidence() actool.CoreTool {
	return writeTool("replay_finding_evidence",
		"机械证据重放：把一条漏洞绑定的流量证据原样再发一次，比对状态码与响应体哈希，零推理给出复现判定（reproduced=同状态同响应 / changed=状态一致但响应体变了，常见于动态内容 / differs=状态码变了 / error=请求失败）。每条成功重放都带 computable.arithmetic——录制值与实测值的可复算算式原文（如 Δlen=+16 (1250−1234)），写 finding 的 evidence / 复现结论时逐字引用这组算式，不要自己另算或改写数值。gap_seconds 默认 25（可传 5~120，显式传 0 才关闭）：**默认即做跨时间一致性**——把最多 3 条成功证据间隔后各再发一次，输出 temporal.verdict——frozen=间隔两次状态码/响应体/ETag/Last-Modified 全一致，这条证据没有时间维度，不能单凭它把结果升到 L2；drift=至少一项有独立变化；inconclusive=第二次请求失败。frozen 不等于蜜罐，只说明本条证据不足以独立证明，要换入口或制造可观测副作用后再验；Date 只作存活信号不算漂移。判据见 playbook 第 4 条。重放会真实打到目标并走录制代理留痕，只在目标授权范围内使用。",
		obj(map[string]any{
			"finding_id":  idp("要复测的漏洞节点 id（须已有绑定的流量证据）"),
			"timeout":     intp("单条请求超时秒数，默认 20"),
			"gap_seconds": intp("跨时间一致性间隔秒数，5~120；默认 25（默认即开启），显式传 0 才关闭。额外重放最多 3 条，总请求数上限 6"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID  json.RawMessage `json:"finding_id"`
				Timeout    int             `json:"timeout"`
				GapSeconds *int            `json:"gap_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			fid := pid(a.FindingID)
			if fid <= 0 {
				return actool.Errorf("finding_id 必填（正整数）"), nil
			}
			if t.evidenceReplay == nil {
				return actool.Errorf("replay_finding_evidence 未启用：宿主未接入流量库，无法读取原始请求"), nil
			}
			timeout := time.Duration(a.Timeout) * time.Second
			if a.Timeout <= 0 {
				timeout = 20 * time.Second
			}
			gap := 25 // 默认即做跨时间一致性：判据不能靠模型记得传参才生效。
			if a.GapSeconds != nil {
				gap = *a.GapSeconds
				if gap != 0 && (gap < 5 || gap > 120) {
					return actool.Errorf("gap_seconds 必须是 5~120 之间的整数，0 表示关闭跨时间比对"), nil
				}
			}
			reqs, err := t.evidenceReplay.ReplayRequests(context.Background(), fid)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("读取漏洞 %d 的绑定证据失败：%v", fid, err)), nil
			}
			if len(reqs) == 0 {
				return jsonResult(map[string]any{
					"finding_id": fid,
					"verdict":    "unavailable",
					"total":      0,
					"note":       "该漏洞没有绑定流量证据，机械重放无从谈起。请先按原 PoC 实际重跑一次拿到请求/响应，或改用复核意图人工核对",
				})
			}
			items := make([]replayItem, 0, len(reqs))
			firstSnaps := make([]temporalSnapshot, len(reqs))
			var nRepro, nChanged, nDiffers, nErr int
			for i, r := range reqs {
				it := t.replayOne(context.Background(), r, timeout, &firstSnaps[i])
				items = append(items, it)
				switch it.Verdict {
				case replayReproduced:
					nRepro++
				case replayChanged:
					nChanged++
				case replayDiffers:
					nDiffers++
				default:
					nErr++
				}
			}
			total := len(items)
			verdict := replayChanged
			switch {
			case nErr == total:
				verdict = replayError
			case nRepro == total:
				verdict = replayReproduced
			case nDiffers > 0:
				verdict = replayDiffers
			case nChanged > 0:
				verdict = replayChanged
			}
			out := map[string]any{
				"finding_id": fid,
				"verdict":    verdict,
				"total":      total,
				"counts": map[string]int{
					"reproduced": nRepro, "changed": nChanged, "differs": nDiffers, "error": nErr,
				},
				"items": items,
				"note":  replayNote(verdict, nRepro, nChanged, nDiffers, nErr),
			}
			if gap > 0 {
				temporal, err := t.temporalConsistency(ctx, reqs, items, firstSnaps, timeout, gap)
				if err != nil {
					out["temporal"] = map[string]any{"verdict": "inconclusive", "note": err.Error()}
				} else {
					out["temporal"] = temporal
				}
			}
			return jsonResult(out)
		})
}

// replayNote 把汇总结果翻译成一句可执行的话——判定只是数字，模型需要知道下一步。
func replayNote(verdict string, nRepro, nChanged, nDiffers, nErr int) string {
	switch verdict {
	case replayReproduced:
		return "证据完全复现（状态码与响应体哈希一致），可直接支撑漏洞成立"
	case replayChanged:
		return "状态码一致但响应体不同：先看 items 里的 body_preview 与角色标注，判断是动态内容（时间戳/CSRF）还是漏洞已修复。动态内容导致的哈希差异不构成反驳"
	case replayDiffers:
		return "状态码与录制时不同：命中条件可能已变化（修复、会话失效、WAF）。检查 items 里 got_status 与 error，再决定是重新取证据还是标记不可复现"
	default:
		return "全部重放失败：多为连接/超时/被拦截，不是「漏洞不存在」。先确认目标可达与会话是否仍有效"
	}
}
