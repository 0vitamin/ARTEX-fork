// 从漏洞类别 + 证据文本推断 CVSS 指标，算出系统判定的等级。
//
// 设计原则：不猜、不抬。每一条指标都必须能在证据原文里找到依据；
// 找不到就不给分。证据里出现「未登录」「系统异常」这类反证时，明确按没拿到数据处理。
//
// 为什么不上 AI：同一个 CORS 配置，AI 心情好给 0.85、心情差给 0.60，
// 报给人看就是"三个高危没人服"。用规则从证据里抽指标，同样的证据算出同样的分。
package severity

import (
	"fmt"
	"regexp"
	"strings"
)

// Inference 是对一条漏洞的定级推断结果。
type Inference struct {
	Level       Level    `json:"level"`
	Score       float64  `json:"score"`
	Vector      Vector   `json:"vector"`
	Category    string   `json:"category"`
	Chained     bool     `json:"chained"`     // 是否被并入其它条目（去重）
	Missing     []string `json:"missing"`     // 想升级还缺哪些证据（必须补）
	Suggestions []string `json:"suggestions"` // 可选提升项（不补也能成立）
	Reasons     []string `json:"reasons"`     // 判定依据（给人看）
	Downgrade   bool     `json:"downgrade"`   // 是否被硬门槛降过档
}

var (
	reACAC   = regexp.MustCompile(`(?i)access-control-allow-credentials\s*:\s*true|\bACAC\s*:\s*true`)
	reACAO   = regexp.MustCompile(`(?i)access-control-allow-origin\s*:\s*(\S+)`)
	reACAM   = regexp.MustCompile(`(?i)access-control-allow-methods\s*:\s*(\S+)`)
	rePhone  = regexp.MustCompile(`1[3-9]\d{9}`)
	reIDCard = regexp.MustCompile(`\b\d{17}[\dXx]\b`)
	reUID    = regexp.MustCompile(`(?i)"(uid|user_?id|mid)"\s*:\s*"?\d{3,}`)
	reOrder  = regexp.MustCompile(`(?i)订单号|order_?id|orderNo|"order"\s*:`)
	reToken  = regexp.MustCompile(`(?i)access_?token|refresh_?token|session_?id`)
	reAmount = regexp.MustCompile(`(?i)"(amount|balance|price|pay_?amount)"\s*:\s*[\d.]+|金额|余额`)

	// 明确「没拿到数据」的反证。
	reNoAuthFail = regexp.MustCompile(`(?i)账号未登录|未登录|请先登录|not\s*login|unauthori[sz]ed|401\s|token\s*(无效|过期)|invalid\s*token|权限不足|无权限|access\s*denied|403\s*forbidden`)
	reBizError   = regexp.MustCompile(`(?i)系统异常|系统错误|服务异常|internal\s*error|80150010|-101\b|code"?\s*:\s*-?\d{3,}\s*,?\s*"?msg"?\s*:\s*"(异常|错误|失败)`)

	// 明确「能写」的痕迹。
	reWriteOK = regexp.MustCompile(`(?i)(PUT|DELETE|PATCH)\s+/[^\s]*\s+HTTP/[12]\.[01]"\s+(200|201|204)`)

	// 子域接管证据。
	reDNS   = regexp.MustCompile(`(?i)\bA\s+(record|记录)?\b.*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|->\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|解析到|NXDOMAIN|CNAME`)
	reCert  = regexp.MustCompile(`(?i)subject\s*=|issuer\s*=|证书|CN\s*=\s*`)
	reStack = regexp.MustCompile(`(?i)stack\s*trace|at\s+\w+\.\w+\s*\(|\.go:\d+|\.js:\d+|node_modules`)
)

// NormalizeCategory 把各种写法的漏洞类别归成一个规范键。
func NormalizeCategory(vulnClass, name string) string {
	s := strings.ToLower(vulnClass + " " + name)
	switch {
	case strings.Contains(s, "cors") || strings.Contains(s, "跨域") || strings.Contains(s, "跨源"):
		return "cors"
	case strings.Contains(s, "sqli") || strings.Contains(s, "sql注入") || strings.Contains(s, "sql 注入") ||
		strings.Contains(s, "注入") || strings.Contains(s, "injection"):
		return "sqli"
	case strings.Contains(s, "越权") || strings.Contains(s, "idor") || strings.Contains(s, "未授权") ||
		strings.Contains(s, "权限绕过") || strings.Contains(s, "水平权限") || strings.Contains(s, "垂直权限"):
		return "authz"
	case strings.Contains(s, "子域") || strings.Contains(s, "subdomain") || strings.Contains(s, "接管") ||
		strings.Contains(s, "takeover"):
		return "subdomain_takeover"
	case strings.Contains(s, "泄露") || strings.Contains(s, "信息泄漏") || strings.Contains(s, "info leak") ||
		strings.Contains(s, "metrics") || strings.Contains(s, "堆栈") || strings.Contains(s, "版本"):
		return "info_leak"
	case strings.Contains(s, "ssrf"):
		return "ssrf"
	case strings.Contains(s, "上传") || strings.Contains(s, "upload"):
		return "upload"
	case strings.Contains(s, "xss"):
		return "xss"
	default:
		return "generic"
	}
}

// hasRealData 判断证据里有没有真实业务字段——这是「读到数据」的硬依据。
func hasRealData(evidence string) (bool, string) {
	switch {
	case rePhone.MatchString(evidence):
		return true, "证据里出现手机号"
	case reIDCard.MatchString(evidence):
		return true, "证据里出现身份证号"
	case reOrder.MatchString(evidence):
		return true, "证据里出现订单号字段"
	case reToken.MatchString(evidence):
		return true, "证据里出现 token/session 值"
	case reUID.MatchString(evidence):
		return true, "证据里出现用户 ID 字段"
	case reAmount.MatchString(evidence):
		return true, "证据里出现金额/余额字段"
	}
	return false, ""
}

// Infer 从漏洞类别和证据推断等级。
// aiSeverity 是 worker 上报的原始等级；最终结果取两者中较低的那个（宁低不高），
// 差异会体现在 Reasons 里，页面同时显示两个值供人工推翻。
func Infer(vulnClass, name, evidence, aiSeverity string) Inference {
	category := NormalizeCategory(vulnClass, name)
	low := strings.ToLower(evidence)

	in := Inference{Category: category}
	add := func(s string) { in.Reasons = append(in.Reasons, s) }
	miss := func(s string) { in.Missing = append(in.Missing, s) }
	suggest := func(s string) { in.Suggestions = append(in.Suggestions, s) }

	// 反证优先：出现「未登录 / 系统异常」就不给数据读取分。
	noAuth := reNoAuthFail.MatchString(low)
	bizErr := reBizError.MatchString(low)
	realData, dataHint := hasRealData(evidence)
	if noAuth || bizErr {
		realData = false
		if noAuth {
			add("证据显示请求未通过认证（未登录/401/403），拿不到业务数据")
		}
		if bizErr {
			add("证据显示响应是业务报错，不是正常数据")
		}
	}
	if realData {
		add(dataHint)
	}

	v := Vector{AV: "N", AC: "L", PR: "N", UI: "R", S: "U", C: "N", I: "N", A: "N"}

	switch category {
	case "cors":
		acac := reACAC.MatchString(evidence)
		acaoMatch := reACAO.FindStringSubmatch(evidence)
		wildcard := false
		if len(acaoMatch) > 1 {
			wildcard = strings.TrimSpace(acaoMatch[1]) == "*"
		}
		switch {
		case acac:
			add("响应头 Access-Control-Allow-Credentials: true")
			v.C = "L"
		case acaoMatch != nil:
			add("存在 Access-Control-Allow-Origin 响应头，但未确认允许携带凭据")
		}
		if wildcard && acac {
			// 通配 ACAO 与 ACAC:true 在浏览器端互斥，实际带凭据的跨域读取不会成功。
			v.C = "N"
			add("ACAO 为通配符 * 却同时声明 ACAC:true，浏览器会拒绝该跨域请求，实际不可利用")
			miss("把 ACAO 改成回显攻击者可控的具体源再复验")
		}
		if realData {
			v.C = "H"
			v.S = "C" // 读到的是登录用户的业务数据，作用域改变
		} else {
			miss("带登录态实际读取业务数据（订单号/手机号等），证明伤害闭环")
		}
		if reWriteOK.MatchString(evidence) {
			v.I = "L"
			add("存在跨域写请求成功记录")
		}
		if reACAM.MatchString(evidence) && !reWriteOK.MatchString(evidence) {
			suggest("预检放行了写方法，可实测一次跨域写入以提升完整性影响")
		}
		// 硬门槛：ACAO 回显 + ACAC 缺一不可
		if acaoMatch == nil || !acac {
			in.Downgrade = true
			add("缺少 ACAO 回显或 ACAC:true 的实测证据，按配置缺陷降档")
		}

	case "sqli":
		timeBased := strings.Contains(low, "sleep") || strings.Contains(low, "delay") ||
			strings.Contains(low, "pg_sleep") || strings.Contains(low, "benchmark")
		hasRows := realData || strings.Contains(low, "union select") || strings.Contains(low, "information_schema")
		switch {
		case hasRows:
			v.C = "H"
			add("证据显示成功读取到库内数据")
		case timeBased:
			v.C = "H"
			v.AC = "H"
			add("证据显示可复现的时间盲注差异")
		case strings.Contains(low, "sql syntax") || strings.Contains(low, "you have an error in your sql"):
			v.C = "L"
			add("仅确认报错型注入，未取到数据")
			miss("实际取数或可复现延时差异，才能证明可读库")
		default:
			miss("注入点可复现的具体证据（取数内容或延时毫秒数）")
		}

	case "authz":
		if realData {
			v.C = "H"
			v.S = "C"
			v.PR = "L"
			add("证据显示越权拿到了他人业务数据")
		} else {
			v.C = "L"
			v.PR = "L"
			miss("实际读到他人的数据（不能只凭返回 200 判定）")
			in.Downgrade = true
			add("未证明拿到他人数据，按接口暴露降档")
		}

	case "subdomain_takeover":
		dns := reDNS.MatchString(evidence)
		cert := reCert.MatchString(evidence)
		switch {
		case dns && cert:
			v.C = "H"
			v.S = "C"
			v.AC = "L"
			add("DNS 指向外部主机且证书归属于外部域名，接管成立")
		case dns:
			v.C = "L"
			v.S = "C"
			add("仅确认 DNS 指向外部，未验证证书/页面内容归属")
			miss("证书 subject 或页面内容归属，证明子域确被他人控制")
			in.Downgrade = true
		default:
			v.C = "L"
			miss("DNS 解析与证书归属证据")
			in.Downgrade = true
		}

	case "info_leak":
		switch {
		case reIDCard.MatchString(evidence) || reToken.MatchString(evidence):
			v.C = "H"
			add("泄露内容含身份证号/token 等强敏感字段")
		case realData:
			v.C = "H"
			add("泄露内容含业务字段")
		case reStack.MatchString(evidence):
			v.C = "L"
			add("泄露堆栈/框架信息，未含业务数据")
			miss("泄露内容中的敏感业务字段，才能提升机密性影响")
		default:
			v.C = "L"
			add("仅暴露服务元信息")
		}

	case "ssrf":
		v.C = "L"
		v.S = "C"
		if strings.Contains(low, "169.254.169.254") || strings.Contains(low, "metadata") {
			v.C = "H"
			add("证据显示可访问云元数据接口")
		} else {
			miss("可访问的内网服务响应内容")
		}

	case "upload":
		v.I = "H"
		v.C = "L"
		if strings.Contains(low, ".jsp") || strings.Contains(low, ".php") || strings.Contains(low, "shell") {
			v.I = "H"
			v.C = "H"
			add("证据显示可上传可执行脚本")
		} else {
			miss("上传后可执行的证据（解析成功或回连）")
		}

	case "xss":
		v.C = "L"
		v.I = "L"
		if strings.Contains(low, "cookie") || strings.Contains(low, "document.domain") {
			v.C = "H"
			add("证据显示可读取 Cookie/敏感 DOM")
		} else {
			miss("可实际执行的证明（弹窗/窃取 Cookie 的 PoC 输出）")
		}

	default:
		// 未知类别：只按「有没有真实数据」给保守分
		if realData {
			v.C = "H"
			v.S = "C"
			add("证据含真实业务数据")
		} else {
			v.C = "L"
			miss("能证明危害闭环的实际数据")
		}
	}

	score, level, err := v.Score()
	if err != nil {
		// 理论不可达：向量都由本函数构造，取值受控。
		level = LevelLow
		score = 0
		add("向量计算失败：" + err.Error())
	}

	// 等级严格由分数决定，不再做任何额外上下调整：分数和等级对不上，报告就没人信。
	// 「前置条件不完整」只体现为 Downgrade 标记 + Missing 清单，提示人去看，不偷偷改档。
	// 业务敏感度同理：CVSS 只算技术影响，拿到个人信息这件事写进 Reasons 让人自己把握，
	// 不拿它去覆盖公式结果。
	if in.Downgrade {
		add("实测前置条件不完整，按现有证据保守给分")
	}
	if level.Rank() <= LevelMedium.Rank() &&
		(rePhone.MatchString(evidence) || reIDCard.MatchString(evidence) || reOrder.MatchString(evidence)) {
		add("证据含个人敏感字段（手机号/身份证/订单号），CVSS 只算技术影响；按业务口径可人工上调")
	}

	// 与 worker 上报值对照：只提示，不改分。上报高了会被这里点出来，上报低了不动。
	ai := aiSeverityLevel(aiSeverity)
	if ai != LevelNone && ai.Rank() > level.Rank() {
		add(fmt.Sprintf("上报等级 %s 高于证据能支撑的 %s（CVSS %.1f），以证据为准", ai.Zh(), level.Zh(), score))
	}

	in.Level = level
	in.Score = score
	in.Vector = v
	return in
}

func aiSeverityLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "严重":
		return LevelCritical
	case "high", "高危", "高":
		return LevelHigh
	case "medium", "中危", "中":
		return LevelMedium
	case "low", "低危", "低":
		return LevelLow
	default:
		return LevelNone
	}
}

func aiSeverityRank(s string) int { return aiSeverityLevel(s).Rank() }
