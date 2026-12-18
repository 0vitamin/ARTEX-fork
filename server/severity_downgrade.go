package server

import (
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/severity"
)

// severityDowngradeTarget 决定 validator 复核冲突成立后，是否要把等级下调。
//
// 背景：validator 勾了「实际影响已验证」，但交叉校验发现证据原文支撑不了（Missing 非空）。
// 此时若 findings.severity 仍挂着一个比证据更高的等级，报告就会出现
// 「高危 + 实际影响未验证」这种自相矛盾。以证据为准把等级拉回能支撑的档位。
//
// 只降不抬：证据不足时往下调，绝不反过来把低危抬成高危（宁低不高）。
// 返回 (新等级, 判定依据, 是否要降)；不需要降时 ok=false。
func severityDowngradeTarget(curSeverity string, inf *severity.Inference) (string, string, bool) {
	if inf == nil {
		return "", "", false
	}
	newSev := string(inf.Level)
	if newSev == "none" {
		newSev = db.SeverityLow
	}
	prevRank := map[string]int{
		"critical": 4, "high": 3, "medium": 2, "low": 1,
	}[curSeverity]
	if !db.ValidSeverity(newSev) || inf.Level.Rank() >= prevRank {
		return "", "", false
	}
	reason := strings.Join(inf.Reasons, "；") +
		"；前置评判复核判定实际影响未验证，按证据从 " + curSeverity + " 调整为 " + newSev
	return newSev, reason, true
}
