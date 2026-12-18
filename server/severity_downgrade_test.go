package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/severity"
)

func inf(level severity.Level) *severity.Inference {
	return &severity.Inference{
		Level:   level,
		Score:   5.3,
		Reasons: []string{"证据里只有配置回显，没有读到业务数据"},
		Missing: []string{"实际被读取的敏感数据样本"},
	}
}

func TestSeverityDowngradeTarget(t *testing.T) {
	cases := []struct {
		name     string
		cur      string
		inf      *severity.Inference
		wantOK   bool
		wantSev  string
	}{
		{"高危降中危", "high", inf(severity.LevelMedium), true, "medium"},
		{"严重降高危", "critical", inf(severity.LevelHigh), true, "high"},
		{"高危降低危", "high", inf(severity.LevelLow), true, "low"},
		{"等级一致不动", "high", inf(severity.LevelHigh), false, ""},
		{"只降不抬：中危证据更硬也不抬", "medium", inf(severity.LevelCritical), false, ""},
		{"只降不抬：低危不抬成高危", "low", inf(severity.LevelHigh), false, ""},
		{"无推断不降", "high", nil, false, ""},
		{"未知等级不降", "", inf(severity.LevelLow), false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotSev, reason, ok := severityDowngradeTarget(c.cur, c.inf)
			if ok != c.wantOK {
				t.Fatalf("ok=%v want %v (sev=%q reason=%q)", ok, c.wantOK, gotSev, reason)
			}
			if !ok {
				return
			}
			if gotSev != c.wantSev {
				t.Fatalf("sev=%q want %q", gotSev, c.wantSev)
			}
			if !strings.Contains(reason, "调整为 "+c.wantSev) {
				t.Fatalf("原因行没写清新等级: %q", reason)
			}
			if !strings.Contains(reason, c.cur) {
				t.Fatalf("原因行没写清原等级 %q: %q", c.cur, reason)
			}
		})
	}
}

func TestSeverityDowngradeTargetNoneBecomesLow(t *testing.T) {
	// CVSS 0 分（Level="none"）在库里没有对应等级，按约定落成低危，不能写个非法值进去。
	sev, _, ok := severityDowngradeTarget("medium", inf(severity.Level("none")))
	if !ok {
		t.Fatal("中等遇 0 分证据应该降档")
	}
	if sev != "low" {
		t.Fatalf("none 应映射为 low，得到 %q", sev)
	}
}
