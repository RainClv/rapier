package report

// 报告里的截图只认人工上传/粘贴的那一张：服务端不再把 HTTP 报文栅格化成 PNG。
// 报文本身以 RAW 代码块呈现在「漏洞复现流程」里，图片位留给操作者自己截的图。
// RenderTrafficShot 因此只做一件事——把已存的人工 PNG 原样透传（带合法性校验），
// 没有人工图就返回 nil，docx / markdown 渲染层据此跳过该图位。

import (
	"bytes"
	"image/png"

	"github.com/RainClv/rapier/pkg/db"
)

// RenderTrafficShot 返回该绑定的人工截图 PNG；无人工图或 PNG 损坏时返回 nil。
// 调用方对 nil 的处理是「跳过这个图位」，不会产生空图或报错。
func RenderTrafficShot(shot db.TrafficShot) ([]byte, error) {
	if len(shot.PNG) == 0 {
		return nil, nil
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(shot.PNG))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, nil
	}
	return shot.PNG, nil
}
