package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/codeaudit"
	"github.com/RainClv/rapier/pkg/db"
)

// PatchVerdict 是补丁验证的工件派生结论（零 LLM 判定）。
type PatchVerdict struct {
	FindingID     string       `json:"finding_id"`
	StaticApplied bool         `json:"static_applied"` // diff 在隔离副本可应用
	Replayed      int          `json:"replayed"`       // 重放条数
	Changed       int          `json:"changed"`        // 响应与录制不一致的条数
	Reproduced    int          `json:"reproduced"`     // 与录制完全一致的条数
	Verdict       string       `json:"verdict"`        // fixed | inconclusive
	Note          string       `json:"note"`
	Items         []replayItem `json:"items,omitempty"`
}

// PatchStore 由 host 注入：读补丁草案元数据、写回验证结论。
// agent 包不依赖 db 具体实现，避免包循环。
type PatchStore interface {
	GetPatchDraft(ctx context.Context, findingID int64) (*db.FindingPatchDraft, error)
	SetPatchVerifyResult(ctx context.Context, findingID int64, verdict, note string) error
}

func (t *ToolSet) SetPatchStore(s PatchStore) { t.patchStore = s }
func (w *Worker) SetPatchStore(s PatchStore)  { w.patchStore = s }

// verifyPatch 把三件事串成一条闭环：
//  1. 从 PatchStore 读补丁草案（diff 路径 + 源码位置）；
//  2. 在**隔离副本**应用 diff，确认可应用（绝不写回用户仓库）；
//  3. 对 finding 绑定流量原样重放，比对状态码与响应哈希。
//
// 判定纪律：
//   - 补丁只有在**已部署到目标环境**前提下，重放的差异才能归因于补丁。
//     因此调用方必须显式给 patch_deployed=true；否则一律 inconclusive。
//   - 即使已部署，只要有任意一条 reproduced（补丁未覆盖该入口），仍为
//     inconclusive，不得判 fixed。
func (t *ToolSet) verifyPatch() actool.CoreTool {
	return writeTool("verify_patch",
		"验证一个已有补丁草案：在隔离副本应用 diff，并对该漏洞绑定流量原样重放、机械比对状态码与响应哈希。默认只取证不判 fixed——只有在补丁确实已部署到目标环境时，才传 patch_deployed=true；即便如此，只要还有一条请求仍与录制一致，就保持 inconclusive。结论由工件派生，不靠模型判断。",
		obj(map[string]any{
			"finding_id":     idp("要验证的漏洞 finding id"),
			"patch_deployed": map[string]any{"type": "boolean", "description": "补丁是否已部署到目标环境；默认 false，只取证不判 fixed"},
			"timeout":        intp("单条重放超时秒数，默认 20"),
		}, "finding_id"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID     json.RawMessage `json:"finding_id"`
				PatchDeployed bool            `json:"patch_deployed"`
				Timeout       int             `json:"timeout"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			fid := pid(a.FindingID)
			if fid <= 0 {
				return actool.Errorf("finding_id 必须是有效数字"), nil
			}
			if t.patchStore == nil {
				return actool.Errorf("补丁验证未装配：host 未提供 PatchStore"), nil
			}
			patch, err := t.patchStore.GetPatchDraft(ctx, fid)
			if err != nil || patch == nil {
				return actool.Errorf(fmt.Sprintf("读取补丁草案失败：%v", err)), nil
			}
			if !patch.Applicable || patch.DiffPath == "" {
				return actool.Errorf("补丁草案不可应用或缺少 diff 文件，请先生成草案"), nil
			}

			// 1) 隔离副本：找到补丁文件所在的白名单根，复制目标文件到临时目录，
			// 在副本上应用 diff。绝不写回用户仓库。
			diffData, rerr := os.ReadFile(patch.DiffPath)
			if rerr != nil {
				return actool.Errorf(fmt.Sprintf("读取 diff 文件失败：%v", rerr)), nil
			}
			root, found := patchRoot(t.codeAuditConfig, patch.File)
			if !found {
				return actool.Errorf("补丁源码位置不在白名单目录内，拒绝验证"), nil
			}
			copyDir, cerr := os.MkdirTemp("", "rapier-verify-patch-")
			if cerr != nil {
				return actool.Errorf(fmt.Sprintf("创建隔离副本目录失败：%v", cerr)), nil
			}
			defer os.RemoveAll(copyDir)
			if cerr := copyFileToDir(root, patch.File, copyDir); cerr != nil {
				return actool.Errorf(fmt.Sprintf("复制源码到隔离副本失败：%v", cerr)), nil
			}
			if _, aerr := codeaudit.ApplyTo(copyDir, patch.File, diffData); aerr != nil {
				return actool.Errorf(fmt.Sprintf("补丁在隔离副本上无法应用：%v", aerr)), nil
			}

			// 2) 证据重放（与 replay_finding_evidence 同一套机械比对）。
			if t.evidenceReplay == nil {
				return actool.Errorf("证据重放未装配，无法做运行时回归"), nil
			}
			reqs, err := t.evidenceReplay.ReplayRequests(ctx, fid)
			if err != nil || len(reqs) == 0 {
				return actool.Errorf(fmt.Sprintf("读取 finding #%d 的绑定流量失败：%v", fid, err)), nil
			}
			timeout := 20 * time.Second
			// 上限 1 小时：超大整数乘 time.Second 会 int64 溢出成负值，
			// 导致重放 context 立即超时、验证结论失真。
			if a.Timeout > 0 && a.Timeout <= 3600 {
				timeout = time.Duration(a.Timeout) * time.Second
			}
			out := PatchVerdict{
				FindingID: strconv.FormatInt(fid, 10), StaticApplied: true, Replayed: len(reqs),
			}
			for _, r := range reqs {
				it := t.replayOne(ctx, r, timeout)
				out.Items = append(out.Items, it)
				switch it.Verdict {
				case replayReproduced:
					out.Reproduced++
				case replayChanged, replayDiffers:
					out.Changed++
				}
			}
			// 3) 结论派生：默认取证（inconclusive）；部署确认 + 全部条目发生变化才 fixed。
			out.Verdict = "inconclusive"
			switch {
			case !a.PatchDeployed:
				out.Note = "补丁未确认部署到目标环境；本次只取证，不判 fixed。"
			case out.Reproduced > 0:
				out.Note = fmt.Sprintf("有 %d 条请求仍与录制一致，补丁未覆盖全部入口。", out.Reproduced)
			case out.Changed == len(reqs):
				out.Verdict = "fixed"
				out.Note = "补丁已部署且全部绑定流量的响应与录制不一致（工件派生）。"
			default:
				out.Note = "部分请求无法判定，保持 inconclusive。"
			}
			// 写回结论（幂等；同结论可重复，不同结论拒绝覆盖）。
			if werr := t.patchStore.SetPatchVerifyResult(ctx, fid, out.Verdict, out.Note); werr != nil {
				return actool.Errorf(fmt.Sprintf("验证结论写回失败：%v", werr)), nil
			}
			return jsonResult(out)
		})
}

// patchRoot 找到补丁文件所在的白名单根目录。
// file 来自 DB 补丁草案，必须拒绝 .. 逃逸，否则会为越界路径"背书"。
func patchRoot(provider CodeAuditConfigProvider, file string) (string, bool) {
	if provider == nil {
		return "", false
	}
	cfg := provider.CodeAuditConfig().Normalize()
	for _, root := range cfg.Roots {
		p := filepath.Join(root, file)
		rootAbs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		pAbs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(rootAbs, pAbs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		if info, err := os.Stat(pAbs); err == nil && !info.IsDir() {
			return root, true
		}
	}
	return "", false
}

// copyFileToDir 把 root/<rel> 复制到 dstDir/<rel>，只创建必要子目录。
// 两端都做越界校验：src 不能逃出 root，dst 不能逃出 dstDir——否则 rel 含
// ../../ 时会越界读白名单外的文件、并写到临时目录之外（任意文件写）。
func copyFileToDir(root, rel, dstDir string) error {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	srcAbs, err := filepath.Abs(filepath.Join(rootAbs, rel))
	if err != nil {
		return err
	}
	relToRoot, err := filepath.Rel(rootAbs, srcAbs)
	if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
		return fmt.Errorf("源码路径越界: %s", rel)
	}
	data, err := os.ReadFile(srcAbs)
	if err != nil {
		return err
	}
	dstDirAbs, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}
	dstAbs, err := filepath.Abs(filepath.Join(dstDirAbs, relToRoot))
	if err != nil {
		return err
	}
	relToDst, err := filepath.Rel(dstDirAbs, dstAbs)
	if err != nil || relToDst == ".." || strings.HasPrefix(relToDst, ".."+string(filepath.Separator)) {
		return fmt.Errorf("副本路径越界: %s", rel)
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dstAbs, data, 0o600)
}

// PatchDir 给出任务补丁落盘目录：<workDir>/tasks/<taskID>/patches。
func PatchDir(workDir string, taskID int64) string {
	return filepath.Join(ensureRunDir(workDir, taskID, 0), "patches")
}

// PatchFileName 是 <finding_id>.diff。
func PatchFileName(findingID int64) string {
	return strings.TrimSpace(strconv.FormatInt(findingID, 10)) + ".diff"
}
