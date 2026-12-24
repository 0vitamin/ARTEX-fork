package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 每个覆盖维度都必须有探针脚本，否则兜底派出去的方向 worker 只能靠自己瞎想——
// 而这条链路存在的意义恰恰是「模型不肯/不会想」。
func TestLanePlaybooksCoverAllLanes(t *testing.T) {
	for _, lane := range fallbackLanes {
		pb := lanePlaybook(lane.Key)
		if pb == "" {
			t.Errorf("维度 %s 缺少探针脚本（lanePlaybooks）", lane.Key)
			continue
		}
		if !strings.Contains(pb, "curl") {
			t.Errorf("维度 %s 的脚本里没有 curl：%q", lane.Key, pb)
		}
	}
	// 反向：表里不能有 fallbackLanes 里不存在的键（防止改名后留下孤儿脚本）。
	known := map[string]bool{}
	for _, lane := range fallbackLanes {
		known[lane.Key] = true
	}
	for k := range lanePlaybooks {
		if !known[k] {
			t.Errorf("lanePlaybooks 里有多余的维度 %q（fallbackLanes 里没有）", k)
		}
	}
}

func TestRenderLanePlaybook(t *testing.T) {
	// 非兜底意图：不注入。模型自己派的有具体上下文，塞通用脚本只会干扰。
	own := &db.Node{Payload: []byte(`{"summary":"测 /api/user 的越权"}`)}
	if got := renderLanePlaybook(own); got != "" {
		t.Errorf("非兜底意图不应注入脚本，got %q", got)
	}
	// 兜底意图：注入，且带维度标记与 curl。
	p, _ := json.Marshal(map[string]any{"fallback": true, "lane": "idor", "summary": "x"})
	fb := &db.Node{Payload: p}
	got := renderLanePlaybook(fb)
	if !strings.Contains(got, "覆盖维度 idor") || !strings.Contains(got, "curl") {
		t.Errorf("兜底意图应注入 idor 脚本，got %q", got)
	}
	// 未知维度：不注入也不 panic。
	p2, _ := json.Marshal(map[string]any{"fallback": true, "lane": "nope"})
	if got := renderLanePlaybook(&db.Node{Payload: p2}); got != "" {
		t.Errorf("未知维度不应注入，got %q", got)
	}
	if got := renderLanePlaybook(nil); got != "" {
		t.Errorf("nil 意图不应注入，got %q", got)
	}
}
