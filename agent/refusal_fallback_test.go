package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newTestExploration 建一个一次性 exploration，测试结束清理。
func newTestExploration(t *testing.T) (*db.DB, *db.ExplorationStore) {
	t.Helper()
	d := testDB(t)
	expID, err := d.CreateExploration("refusal-fallback-test", "覆盖测试")
	if err != nil {
		t.Fatalf("create exploration: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
		d.Close()
	})
	return d, d.Exploration(expID)
}

// TestDeterministicPlan_DispatchesWhenRefused 核心用例：
// 模型拒答时，兜底必须真的把意图写进 frontier（state=open），worker 才能领到活。
func TestDeterministicPlan_DispatchesWhenRefused(t *testing.T) {
	_, ts := newTestExploration(t)

	n, err := DeterministicPlan(1, nil, ts, "对目标做安全测试")
	if err != nil {
		t.Fatalf("兜底规划失败: %v", err)
	}
	if n != fallbackMaxPerRound {
		t.Fatalf("单轮应派 %d 条，实际 %d", fallbackMaxPerRound, n)
	}

	// 关键验证：frontier 真的能读到这些意图（worker 就是从这里领的）。
	fr, err := ts.Frontier(50)
	if err != nil {
		t.Fatalf("读 frontier 失败: %v", err)
	}
	if len(fr) != n {
		t.Fatalf("frontier 里应有 %d 条意图，实际 %d", n, len(fr))
	}
	for _, node := range fr {
		if node.Kind != db.KindIntent {
			t.Errorf("frontier 节点 kind 应为 intent，实际 %s", node.Kind)
		}
		if node.State != "open" {
			t.Errorf("frontier 节点 state 应为 open，实际 %s", node.State)
		}
		var p map[string]any
		if err := json.Unmarshal(node.Payload, &p); err != nil {
			t.Fatalf("payload 解析失败: %v", err)
		}
		// payload 必须带 summary —— worker 与工具只认这个 key。
		s, _ := p["summary"].(string)
		if strings.TrimSpace(s) == "" {
			t.Error("意图 payload 缺少 summary，worker 读不到")
		}
		if fb, _ := p["fallback"].(bool); !fb {
			t.Error("兜底意图应标 fallback=true，便于界面与日志区分来源")
		}
	}
}

// TestDeterministicPlan_DedupesByLane 兜底不能重复派同一维度。
func TestDeterministicPlan_DedupesByLane(t *testing.T) {
	_, ts := newTestExploration(t)

	n1, err := DeterministicPlan(1, nil, ts, "g")
	if err != nil {
		t.Fatalf("第一次兜底失败: %v", err)
	}
	n2, err := DeterministicPlan(1, nil, ts, "g")
	if err != nil {
		t.Fatalf("第二次兜底失败: %v", err)
	}
	if n1 != fallbackMaxPerRound || n2 != fallbackMaxPerRound {
		t.Fatalf("两次应各派 %d 条，实际 %d / %d", fallbackMaxPerRound, n1, n2)
	}
	// 已派过的维度不能再派：两次派发的 summary 不应有重复维度标记。
	fr, err := ts.Frontier(50)
	if err != nil {
		t.Fatalf("读 frontier 失败: %v", err)
	}
	seen := map[string]bool{}
	for _, node := range fr {
		var p map[string]any
		if err := json.Unmarshal(node.Payload, &p); err != nil {
			continue
		}
		s, _ := p["summary"].(string)
		for _, lane := range fallbackLanes {
			mark := laneMarker(lane.Key)
			if strings.Contains(s, mark) {
				if seen[mark] {
					t.Errorf("维度 %s 被重复派发", lane.Key)
				}
				seen[mark] = true
			}
		}
	}
	if len(seen) != n1+n2 {
		t.Errorf("应覆盖 %d 个不同维度，实际 %d", n1+n2, len(seen))
	}
}

// TestDeterministicPlan_StopsAtTotalCap 防止 worker 反复 blocked 时兜底无限刷意图。
func TestDeterministicPlan_StopsAtTotalCap(t *testing.T) {
	_, ts := newTestExploration(t)

	// 先把上限打满。
	dispatched := 0
	for i := 0; i < 10; i++ {
		n, err := DeterministicPlan(1, nil, ts, "g")
		if err != nil {
			break
		}
		if n == 0 {
			break
		}
		dispatched += n
	}
	if dispatched > fallbackMaxTotal {
		t.Fatalf("兜底派发总数 %d 超过上限 %d", dispatched, fallbackMaxTotal)
	}
	// 再调一次应返回错误（达上限）或 0（维度已用尽），绝不能再刷意图。
	n, err := DeterministicPlan(1, nil, ts, "g")
	if n != 0 {
		t.Errorf("达上限后不应再派意图，实际派了 %d 条", n)
	}
	if err == nil {
		t.Log("维度已全部覆盖，返回 0 条（合理）")
	}
}

// TestDeterministicPlan_RespectsAssetIntercept 兜底不能成为绕过测试范围的后门。
func TestDeterministicPlan_RespectsAssetIntercept(t *testing.T) {
	d, ts := newTestExploration(t)
	_ = d

	// 造一个资产并给它加拦截规则，然后让兜底去派发。
	assets := d.Assets()
	domain := fmt.Sprintf("fallback-intercept-%d.invalid", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Skipf("造资产失败（可能缺表/约束）: %v", err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{assetID}) })

	// 建一条全局拦截规则覆盖该资产。
	rule, err := d.CreateAssetInterceptRule("exact_domain", domain, "测试拦截", true)
	if err != nil {
		t.Skipf("加拦截规则失败: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(rule.ID) })

	// 把资产挂到一条已有节点上，让 collectAnchors 能收集到它。
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"summary": "锚点事实", "asset_ids": []int64{assetID},
	}, 0, "confirmed", "worker", []int64{assetID}); err != nil {
		t.Skipf("建锚点节点失败: %v", err)
	}

	n, err := DeterministicPlan(1, assets, ts, "g")
	if err == nil && n > 0 {
		t.Errorf("资产命中拦截规则时兜底不应派发意图（派了 %d 条）", n)
	}
}
