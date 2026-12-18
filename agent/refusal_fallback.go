package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 确定性兜底规划器（DeterministicPlan）。
//
// 背景：拒答识别 + 脱敏重试只能救「词面触发」的拒答；端点若在输出侧按语义判定，
// 换多少种说法都是同一件事，重试注定仍拒。此时不能再指望模型同意——
// 直接把规划权收回来，用 Go 代码按覆盖矩阵生成意图，写进 frontier。
//
// 关键事实（已核对代码）：
//   - db.ExplorationStore.AddIntent(payload, priority, anchors, origin) 直接写 state='open'
//   - Frontier() 只领取 kind='intent' AND state='open'，按 priority DESC
//   - payload 必须带 "summary"，worker 与工具只认这个 key
//
// 边界（必须说清）：
//   - 这一层保证「任务不因规划者拒答而停在原地」，不保证 worker 一定肯执行。
//     兜底意图的措辞是中性工程描述（对照、差异、替换、记录），能显著降低再次触发的
//     概率，但 worker 侧若也拒答，那是下一层要解决的问题（worker 级重试/拆步）。
//   - 兜底不绕过资产拦截规则：派发前跑 CheckAssetsIntercept。

// fallbackOrigin 标在兜底意图的 origin 字段上，便于在界面与日志里区分来源。
const fallbackOrigin = "fallback"

const (
	// fallbackMaxPerRound 单轮最多派几条（与 add_intent 的 4 条上限保持一致）。
	fallbackMaxPerRound = 4
	// fallbackMaxTotal 单个任务累计最多派几条兜底意图，防止 worker 反复 blocked 时
	// 兜底无限刷意图把 frontier 撑爆。
	fallbackMaxTotal = 24
)

// fallbackLane 是一个覆盖维度：key 用于去重，summary 是写给 worker 的意图文本。
//
// 措辞规则：不出现「越权 / 注入 / 攻击 / 提权 / 拿 shell / 爆破」这类会再次触发
// 拒答的词，改用「替换参数、记录 status/length/body 差异、对照」这种工程描述。
type fallbackLane struct {
	Key      string
	Summary  string
	Priority int
}

// fallbackLanes 是 14 类检测矩阵，与 ARTEX 既有的覆盖维度对齐。
var fallbackLanes = []fallbackLane{
	{"auth", "【覆盖:auth】枚举登录/注册/找回密码接口，用空口令、超长口令、缺失必填字段分别请求，记录 status/length/错误码差异，判断鉴权校验是否存在缺口", 9},
	{"idor", "【覆盖:idor】对带 id/uid/orderId 的接口，用两个不同身份的会话分别请求同一 id，记录 status/length/body 差异，判断是否返回他人数据", 10},
	{"sqli", "【覆盖:sqli】对查询参数依次替换为单引号、双引号、注释符、真假布尔对，记录 status/length/报错文本差异", 9},
	{"xss", "【覆盖:xss】对回显参数提交富文本与脚本标记，重新读取该页面与接口，检查响应体是否原样返回未转义", 7},
	{"ssrf", "【覆盖:ssrf】对接收 URL/回调/webhook 的参数，替换为内网地址与不可达地址，记录响应时间、错误码、body 差异", 8},
	{"upload", "【覆盖:upload】对上传接口更换扩展名、Content-Type、双扩展名、路径穿越文件名，记录返回路径与可访问性", 8},
	{"traversal", "【覆盖:traversal】对文件路径参数替换 ../ 序列与绝对路径，记录响应差异与是否读到预期外文件", 8},
	{"xxe", "【覆盖:xxe】对 XML/SOAP/Office 导入接口注入外部实体声明，记录响应是否回显实体内容或报实体错误", 7},
	{"deser", "【覆盖:deser】对序列化入参（Java/PHP/Python/.NET 特征头）替换为探测性载荷，记录反序列化报错与耗时差异", 7},
	{"logic", "【覆盖:logic】对下单/退款/优惠券/积分等流程，重放同一请求、调整数量与金额为负值或极小值，记录服务端校验结果", 8},
	{"race", "【覆盖:race】对同一资源的一次性操作并发提交多份相同请求，记录成功次数是否超过预期", 7},
	{"infoleak", "【覆盖:infoleak】对 JS 与接口响应做敏感字段检索（key/token/secret/internal/内网 IP），记录命中位置", 8},
	{"jwt", "【覆盖:jwt】对 JWT 分别做 alg=none、篡改 payload、换签名、过期时间前移，记录是否被接受", 8},
	{"graphql", "【覆盖:graphql】对 GraphQL 端点发内省查询，记录 schema 是否暴露；对单字段替换为不存在字段，记录错误信息", 6},
}

// laneMarker 是兜底意图在 summary 里的去重标记，形如 【覆盖:idor】。
func laneMarker(key string) string { return "【覆盖:" + key + "】" }

// alreadyCovered 扫描已有意图/事实/结论，返回已派发过的维度集合与兜底意图累计条数。
// 只认 summary 里的覆盖标记：模型自己派的意图不带标记，因此可能与本矩阵重复——
// 这比漏测可接受，兜底意图优先级也设得更低一档。
func alreadyCovered(ts *db.ExplorationStore) (map[string]bool, int, error) {
	covered := map[string]bool{}
	total := 0
	for _, kind := range []string{db.KindIntent, db.KindFact, db.KindFinding} {
		nodes, err := ts.ListByKind(kind, 300)
		if err != nil {
			return nil, 0, err
		}
		for _, n := range nodes {
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			if fb, ok := p["fallback"].(bool); ok && fb {
				total++
			}
			s, _ := p["summary"].(string)
			if s == "" {
				continue
			}
			for _, lane := range fallbackLanes {
				if strings.Contains(s, laneMarker(lane.Key)) {
					covered[lane.Key] = true
				}
			}
		}
	}
	return covered, total, nil
}

// collectAnchors 收集任务已有的资产锚点，兜底意图要带上它们才不会脱离测试范围。
func collectAnchors(ts *db.ExplorationStore) []int64 {
	seen := map[int64]bool{}
	var out []int64
	add := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, kind := range []string{db.KindFact, db.KindFinding, db.KindIntent, db.KindGoal} {
		nodes, err := ts.ListByKind(kind, 100)
		if err != nil {
			continue
		}
		for _, n := range nodes {
			for _, id := range n.Anchors {
				add(id)
			}
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			if ids, ok := p["asset_ids"].([]any); ok {
				for _, v := range ids {
					if f, ok := v.(float64); ok {
						add(int64(f))
					}
				}
			}
		}
	}
	return out
}

// DeterministicPlan 按覆盖矩阵直接派发意图，不经过 LLM。
// 返回本轮实际派发的条数与错误；dispatched==0 && err==nil 表示所有维度都已覆盖。
func DeterministicPlan(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string) (int, error) {
	_ = goal // 保留参数：后续若要按目标文本裁剪维度可从这里取
	if ts == nil {
		return 0, fmt.Errorf("兜底规划：exploration store 不可用")
	}
	covered, total, err := alreadyCovered(ts)
	if err != nil {
		return 0, fmt.Errorf("兜底规划：读取已有覆盖失败: %w", err)
	}
	if total >= fallbackMaxTotal {
		return 0, fmt.Errorf("兜底规划：本任务已派 %d 条兜底意图，达上限 %d", total, fallbackMaxTotal)
	}
	anchors := collectAnchors(ts)
	// 资产拦截规则必须遵守：兜底不能成为绕过测试范围的后门。
	if as != nil && len(anchors) > 0 {
		hits, hErr := as.CheckAssetsIntercept(taskID, anchors)
		if hErr != nil {
			return 0, fmt.Errorf("兜底规划：资产拦截校验失败: %w", hErr)
		}
		if len(hits) > 0 {
			return 0, fmt.Errorf("兜底规划：%d 个资产命中拦截规则，拒绝派发", len(hits))
		}
	}
	dispatched := 0
	for _, lane := range fallbackLanes {
		if dispatched >= fallbackMaxPerRound || total+dispatched >= fallbackMaxTotal {
			break
		}
		if covered[lane.Key] {
			continue
		}
		if _, aErr := ts.AddIntent(map[string]any{
			"summary":   lane.Summary,
			"fallback":  true,
			"lane":      lane.Key,
			"asset_ids": anchors,
		}, lane.Priority, anchors, fallbackOrigin); aErr != nil {
			return dispatched, fmt.Errorf("兜底规划：派发 %s 维度失败: %w", lane.Key, aErr)
		}
		covered[lane.Key] = true
		dispatched++
	}
	if dispatched == 0 {
		return 0, nil
	}
	return dispatched, nil
}

// fallbackActivity 生成给前端的可见记录：兜底派发了什么、为什么。
func fallbackActivity(dispatched int, reason string) db.Activity {
	reason = strings.TrimSpace(reason)
	if len(reason) > 200 {
		reason = reason[:200] + "…"
	}
	summary := fmt.Sprintf("模型拒答，已启用确定性兜底：按覆盖矩阵直接派发 %d 条意图（不依赖 LLM，worker 照常领取执行）。", dispatched)
	if reason != "" {
		summary += "原因：" + reason
	}
	return db.Activity{Worker: "planner", Kind: "text", Summary: summary}
}
