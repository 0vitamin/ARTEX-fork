// Package severity 实现 CVSS 3.1 基础分计算与等级映射。
//
// 为什么要有这个包：漏洞等级不该由 AI 说"我觉得这是高危"来决定。同一类配置缺陷，
// 拿不到数据的报高危、拿到数据的报中危，写出来的报告就没人服。这里把 CVSS 3.1
// 官方公式落成代码，等级从证据里抽出的指标算出来，谁都能复现。
//
// 参考：FIRST CVSS v3.1 Specification（https://www.first.org/cvss/v3.1/specification-document）
package severity

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// Level 是对外的等级词，与 findings.severity 保持一致。
type Level string

const (
	LevelCritical Level = "critical"
	LevelHigh     Level = "high"
	LevelMedium   Level = "medium"
	LevelLow      Level = "low"
	LevelNone     Level = "none"
)

// 中文标签，给页面和报告用。
func (l Level) Zh() string {
	switch l {
	case LevelCritical:
		return "严重"
	case LevelHigh:
		return "高危"
	case LevelMedium:
		return "中危"
	case LevelLow:
		return "低危"
	default:
		return "无"
	}
}

// Weight 用于「降一档」。
func (l Level) Downgrade() Level {
	switch l {
	case LevelCritical:
		return LevelHigh
	case LevelHigh:
		return LevelMedium
	case LevelMedium:
		return LevelLow
	default:
		return LevelLow
	}
}

// Rank 越大越严重，便于比较。
func (l Level) Rank() int {
	switch l {
	case LevelCritical:
		return 4
	case LevelHigh:
		return 3
	case LevelMedium:
		return 2
	case LevelLow:
		return 1
	default:
		return 0
	}
}

// FromScore 按 CVSS 3.1 官方分档把分数映射为等级。
func FromScore(score float64) Level {
	switch {
	case score >= 9.0:
		return LevelCritical
	case score >= 7.0:
		return LevelHigh
	case score >= 4.0:
		return LevelMedium
	case score > 0:
		return LevelLow
	default:
		return LevelNone
	}
}

// Vector 是 CVSS 3.1 基础指标集合。
type Vector struct {
	AV string // N A L P
	AC string // L H
	PR string // N L H
	UI string // N R
	S  string // U C
	C  string // H L N
	I  string // H L N
	A  string // H L N
}

// String 输出标准向量串，例如 AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N。
func (v Vector) String() string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		v.AV, v.AC, v.PR, v.UI, v.S, v.C, v.I, v.A)
}

// ParseVector 解析标准向量串，允许带或不带 "CVSS:3.1/" 前缀。
func ParseVector(s string) (Vector, error) {
	var v Vector
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "CVSS:3.1/")
	s = strings.TrimPrefix(s, "CVSS:3.0/")
	if s == "" {
		return v, errors.New("空向量")
	}
	for _, part := range strings.Split(s, "/") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			return v, fmt.Errorf("非法片段 %q", part)
		}
		k, val := strings.ToUpper(kv[0]), strings.ToUpper(kv[1])
		switch k {
		case "AV":
			v.AV = val
		case "AC":
			v.AC = val
		case "PR":
			v.PR = val
		case "UI":
			v.UI = val
		case "S":
			v.S = val
		case "C":
			v.C = val
		case "I":
			v.I = val
		case "A":
			v.A = val
		}
	}
	if err := v.Validate(); err != nil {
		return v, err
	}
	return v, nil
}

// Validate 检查九个指标取值合法。
func (v Vector) Validate() error {
	check := func(name, val string, allowed string) error {
		if val == "" {
			return fmt.Errorf("%s 缺失", name)
		}
		if !strings.Contains(allowed, val) {
			return fmt.Errorf("%s=%s 非法（允许 %s）", name, val, allowed)
		}
		return nil
	}
	for _, c := range []struct{ n, v, a string }{
		{"AV", v.AV, "NALP"},
		{"AC", v.AC, "LH"},
		{"PR", v.PR, "NLH"},
		{"UI", v.UI, "NR"},
		{"S", v.S, "UC"},
		{"C", v.C, "HLN"},
		{"I", v.I, "HLN"},
		{"A", v.A, "HLN"},
	} {
		if err := check(c.n, c.v, c.a); err != nil {
			return err
		}
	}
	return nil
}

// roundup 是 CVSS 3.1 规范里的 Roundup：向上取到一位小数，且先消除浮点误差。
func roundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000
	}
	return (math.Floor(float64(intInput)/10000) + 1) / 10
}

// BaseScore 按 CVSS 3.1 公式算基础分。
func (v Vector) BaseScore() (float64, error) {
	if err := v.Validate(); err != nil {
		return 0, err
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[v.AV]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[v.AC]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[v.UI]
	scopeChanged := v.S == "C"
	var pr float64
	if scopeChanged {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[v.PR]
	} else {
		pr = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[v.PR]
	}
	c := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[v.C]
	i := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[v.I]
	a := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[v.A]

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploitability := 8.22 * av * ac * pr * ui

	if impact <= 0 {
		return 0, nil
	}
	var base float64
	if scopeChanged {
		base = math.Min(1.08*(impact+exploitability), 10)
	} else {
		base = math.Min(impact+exploitability, 10)
	}
	return roundup(base), nil
}

// Score 返回分数和等级。
func (v Vector) Score() (float64, Level, error) {
	s, err := v.BaseScore()
	if err != nil {
		return 0, LevelNone, err
	}
	return s, FromScore(s), nil
}
