package agent

import (
	"strings"
	"testing"
)

// TestFrontierTopUpDirective 锁住"前沿见底强制批量补货"硬指令的关键约束：
// - 带 open 计数、一次性 add_intent、最多 4 条；
// - 明确禁止"存在多个独立方向却只派 1 条"；
// - 保留"真强依赖串行链"的例外，不逼模型编造方向。
func TestFrontierTopUpDirective(t *testing.T) {
	for _, open := range []int{0, 1} {
		got := frontierTopUpDirective(open)
		if !strings.Contains(got, "add_intent") {
			t.Fatalf("open=%d: 指令未要求用 add_intent", open)
		}
		if !strings.Contains(got, "intents") {
			t.Fatalf("open=%d: 指令未点名 intents 数组（批量关键）", open)
		}
		if !strings.Contains(got, "最多 4") {
			t.Fatalf("open=%d: 指令未写批量上限", open)
		}
		if !strings.Contains(got, "只派 1 条") {
			t.Fatalf("open=%d: 指令未禁止一条一条发", open)
		}
		if !strings.Contains(got, "强依赖") {
			t.Fatalf("open=%d: 指令未保留串行链例外", open)
		}
		if !strings.Contains(got, "只剩 ") || !strings.Contains(got, " 条") {
			t.Fatalf("open=%d: 指令未带 open 计数", open)
		}
	}
}
