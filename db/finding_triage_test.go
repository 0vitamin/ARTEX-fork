package db

import "testing"

// 这组测试锁定处置状态的确定性门禁规则——它们是纯函数，不依赖数据库，
// 是"AI 产出证据评估、人做裁决"原则在代码层的可执行约束。

func TestFindingStatusWeight(t *testing.T) {
	cases := map[string]int{
		FindingFalsePositive: 1,
		FindingDuplicate:     2,
		FindingIgnored:       3,
		FindingRiskAccepted:  4,
		FindingPending:       0,
		FindingInProgress:    0,
		FindingConfirmed:     0,
		FindingResolved:      0,
		FindingFixed:         0,
		"unknown":            0,
	}
	for status, want := range cases {
		if got := FindingStatusWeight(status); got != want {
			t.Errorf("FindingStatusWeight(%q) = %d, want %d", status, got, want)
		}
	}
}

func TestIsNegativeFindingStatus(t *testing.T) {
	for _, s := range []string{FindingFalsePositive, FindingDuplicate, FindingIgnored, FindingRiskAccepted} {
		if !IsNegativeFindingStatus(s) {
			t.Errorf("%q 应是否定裁决状态", s)
		}
	}
	for _, s := range []string{FindingPending, FindingInProgress, FindingConfirmed, FindingFixed, "x"} {
		if IsNegativeFindingStatus(s) {
			t.Errorf("%q 不应是否定裁决状态", s)
		}
	}
}

func TestIsTerminalFindingStatus(t *testing.T) {
	// 已结案（正面 + 人工否定）：agent 不再操作
	for _, s := range []string{FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted} {
		if !IsTerminalFindingStatus(s) {
			t.Errorf("%q 应为已结案", s)
		}
	}
	// pending / in_progress 未结案
	for _, s := range []string{FindingPending, FindingInProgress, " x"} {
		if s != " x" && IsTerminalFindingStatus(s) {
			t.Errorf("%q 不应为已结案", s)
		}
	}
}

func TestIsAgentSkipStatus(t *testing.T) {
	// 处理中 + 正面结案：agent 必须避开
	for _, s := range []string{FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed} {
		if !IsAgentSkipStatus(s) {
			t.Errorf("%q 应让 agent 避开", s)
		}
	}
	// 否定裁决是深挖线索，保留给 agent（不 skip）
	for _, s := range []string{FindingFalsePositive, FindingDuplicate, FindingIgnored, FindingRiskAccepted, FindingPending} {
		if IsAgentSkipStatus(s) {
			t.Errorf("%q 不应让 agent 避开（线索/待处理需保留）", s)
		}
	}
}

func TestValidateConfidenceLabel(t *testing.T) {
	for _, l := range []string{ConfidenceSufficient, ConfidenceQuestionable, ConfidenceLow, ConfidenceLikelyFalse} {
		if !ValidConfidenceLabel(l) {
			t.Errorf("合法置信标签 %q 被拒", l)
		}
	}
	if ValidConfidenceLabel("") || ValidConfidenceLabel("high") || ValidConfidenceLabel("AI说真的") {
		t.Error("非法置信标签应被拒绝")
	}
}
