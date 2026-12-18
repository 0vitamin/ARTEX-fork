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
	// reToken：不能只认 access_token 这种长名。真实登录响应里最常见的是
	// {"token":"eyJ..."} 或 {"jwt":"..."}，漏掉它就会把「登录成功」判成没威胁。
	reToken  = regexp.MustCompile(`(?i)"?(access_?token|refresh_?token|session_?id|token|jwt)"?\s*[:=]\s*"?[A-Za-z0-9_\-\.]{8,}`)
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

	// —— 执行类漏洞（命令执行/代码执行/反序列化/脚本上传）的证据分级 ——
	//
	// reExecProof：命令回显类铁证，出现即说明命令真的跑起来了。
	// 只收「执行结果特征」，不收 whoami/uname 这类命令名——命令名可能只是 payload
	// 文本，不代表真的执行了。真正的回显是 uid=0(root)、root:x:0:0: 这类结果。
	reExecProof = regexp.MustCompile(`(?i)\buid=\d+\s*\(|gid=\d+\s*\(|root:x:0:0:|nt authority\\system|volume serial number|directory of [a-z]:\\|执行回显|命令回显|命令执行成功`)
	// reExecSignal：只能证明「命令被执行了」的间接证据（延时/外带）。
	// 能执行 sleep 就能执行 rm，所以这一档同样构成完整的命令执行能力。
	reExecSignal = regexp.MustCompile(`(?i)\bsleep\s*\(?\s*\d|pg_sleep|benchmark\s*\(|ping\s+-[cn]\s*\d|dnslog|ceye\.io|burpcollaborator|oast\.(pro|me|site|live)|interactsh|回连成功|reverse\s+shell`)
	// reNeedAuth：这个点得先登录/进后台才能打，PR 不能按无需认证算。
	reNeedAuth = regexp.MustCompile(`(?i)需登录|需要登录|已登录|登录后|登录态|后台|管理员|带\s*cookie|携带\s*cookie|authorization\s*[:：]|cookie\s*[:：]`)
	// reVictimAction：反序列化/CSRF 这类需要受害者动作的场景。
	reVictimAction = regexp.MustCompile(`(?i)诱导|受害者(点击|打开|访问)|钓鱼|社工`)

	// reFileRead：服务器本地文件内容被读出来的铁证。
	reFileRead = regexp.MustCompile(`(?i)root:x:0:0:|daemon:x:1:1:|\[extensions\]|for 16-bit app support|win\.ini|/etc/passwd|/etc/shadow|BEGIN [A-Z ]*PRIVATE KEY`)
	// reWriteStrong：确认写/删/覆盖成功（不含泛化的「上传成功」）。
	reWriteStrong = regexp.MustCompile(`(?i)写入成功|写入文件|删除成功|覆盖成功|已写入|written successfully|deleted successfully`)
	// rePathOverride：上传/写入的路径可控或能覆盖既有文件。
	rePathOverride = regexp.MustCompile(`(?i)\.\./|\.\.\\|任意路径|指定路径|路径可控|覆盖已有|覆盖原文件|filename\s*=\s*["']?[^"'\r\n]*/`)
	// reUploadOK：上传动作本身成功（只证明能写自己的文件）。
	reUploadOK = regexp.MustCompile(`(?i)上传成功|文件已落盘|uploaded successfully|upload\s*ok|201\s*created`)

	// reCrossBoundary：影响是否真的跨出了当前系统/信任边界。
	//
	// 本地拿到 root 只是同一个安全域内的最高权限，CVSS 里仍是 S:U；只有打到云元数据、
	// 内网其它主机、宿主内核这类「后续系统」，才够 S:C。以前执行类无条件给 S:C，
	// 把每个 RCE 都顶到 10.0，分数虚高到没人信。
	reCrossBoundary = regexp.MustCompile(`(?i)169\.254\.169\.254|metadata|内网(扫描|横向|主机|服务|地址)|横向移动|宿主|宿主机|docker\s*sock|/var/run/docker|kubelet|k8s\s*api|其它(用户|租户)|其他(用户|租户)`)
	// reStateChangeOK：请求确实改变了服务端状态（跨站/越权写操作的核心证据）。
	//
	// 抓包文本里状态行和请求行不一定紧挨着，旧的正则要求 `HTTP/1.1"` 后面立刻跟状态码，
	// 换个抓包工具就抓瞎。这里放宽到「危险方法 + 200/201/204 出现在同一段证据里」。
	reStateChangeOK = regexp.MustCompile(`(?is)(POST|PUT|PATCH|DELETE)\s+/\S+.{0,120}?HTTP/[12]\.[01].{0,400}?\b(200|201|204)\b`)
	// reAuthEndpoint：认证端点本身。
	//
	// 登录请求天然是 POST + 200，但它改的是「会话」不是业务数据。如果不把它排除，
	// 「登录成功」就会被 reStateChangeOK 认成「写操作成功」，白送一个 I:H 把弱口令顶到 9.1。
	reAuthEndpoint = regexp.MustCompile(`(?i)/(login|signin|sign_in|auth|oauth|token|sso|session)(/|\?|\s|$)`)
	// reCSRFHit：跨站请求真的生效了。
	reCSRFHit = regexp.MustCompile(`(?i)csrf\s*(poc)?\s*(成功|生效)|修改成功|提交成功|请求已被执行|删除成功|操作成功`)
	// reAdminOp：受影响的操作落在管理端。/admin/xxx 路径本身就是铁证。
	reAdminOp = regexp.MustCompile(`(?i)管理员|后台|越权操作|admin\s*(接口|api|操作|panel)|/admin(/|\b)`)

	// reBrute：靠字典/爆破打进去的，AC 要算 H。
	reBrute = regexp.MustCompile(`(?i)爆破|字典|burp\s*intruder|hydra|口令枚举|password\s*list`)
	// reLoginOK：登录确实成功了。
	// reLoginOK：登录确实成功了。除了明确的「登录成功」字样，还要认客观证据：
	// 登录接口返回了 token/会话 + 状态码 200 —— 「请求了 /login 且拿到了 token」本身就是
	// 登录成功最硬的证据，不能因为没写「成功」两个字就判成没威胁。
	// (?s) 让 . 跨换行：真实证据里 /login、状态码、token 分在三行，不加就永远匹配不上。
	reLoginOK = regexp.MustCompile(`(?is)登录成功|login\s*success|authenticated|已进入后台|进入管理后台|获取到\s*(token|会话|session)|/login.{0,200}\b200\b.{0,200}"?(token|jwt|session|cookie)"?\s*[:=]`)

	// reDoS：服务可用性被打掉。
	reDoS = regexp.MustCompile(`(?i)拒绝服务|denial\s*of\s*service|\bdos\b|资源耗尽|内存耗尽|oomkilled|out\s*of\s*memory|cpu\s*打满|服务不可用|进程崩溃`)
)

// execProven 判断证据里是否存在命令真实执行的痕迹。
func execProven(evidence string) bool {
	return reExecProof.MatchString(evidence) || reExecSignal.MatchString(evidence)
}

// NormalizeCategory 把各种写法的漏洞类别归成一个规范键。
//
// 顺序有讲究：先判关键词唯一的类别（ssrf/cors），再判执行类，
// 最后才是「注入」这种宽泛兜底——否则「命令注入」会被 sqli 吃掉。
func NormalizeCategory(vulnClass, name string) string {
	s := strings.ToLower(vulnClass + " " + name)
	switch {
	case strings.Contains(s, "ssrf") || strings.Contains(s, "服务端请求伪造"):
		return "ssrf"
	case strings.Contains(s, "cors") || strings.Contains(s, "跨域") || strings.Contains(s, "跨源"):
		return "cors"
	case strings.Contains(s, "命令执行") || strings.Contains(s, "命令注入") ||
		strings.Contains(s, "代码执行") || strings.Contains(s, "任意命令") ||
		strings.Contains(s, "rce") || strings.Contains(s, "remote code") ||
		strings.Contains(s, "command injection") || strings.Contains(s, "code execution") ||
		strings.Contains(s, "shell 执行") || strings.Contains(s, "getshell"):
		return "rce"
	case strings.Contains(s, "反序列化") || strings.Contains(s, "deserial") ||
		strings.Contains(s, "unserialize") || strings.Contains(s, "gadget"):
		return "deserialization"
	case strings.Contains(s, "xxe") || strings.Contains(s, "xml 外部实体") ||
		strings.Contains(s, "xml外部实体") || strings.Contains(s, "外部实体注入") ||
		strings.Contains(s, "xml external"):
		return "xxe"
	case strings.Contains(s, "目录穿越") || strings.Contains(s, "路径穿越") ||
		strings.Contains(s, "任意文件读取") || strings.Contains(s, "任意文件下载") ||
		strings.Contains(s, "文件包含") || strings.Contains(s, "path traversal") ||
		strings.Contains(s, "directory traversal") || strings.Contains(s, "lfi"):
		return "path_traversal"
	case strings.Contains(s, "csrf") || strings.Contains(s, "xsrf") || strings.Contains(s, "跨站请求伪造"):
		return "csrf"
	case strings.Contains(s, "弱口令") || strings.Contains(s, "弱密码") ||
		strings.Contains(s, "默认口令") || strings.Contains(s, "默认密码") ||
		strings.Contains(s, "暴力破解") || strings.Contains(s, "爆破") ||
		strings.Contains(s, "weak password") || strings.Contains(s, "default credential") ||
		strings.Contains(s, "brute"):
		return "weak_credential"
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

	// 这个点是否需要先登录才能打：命中就按 PR:L 计，不命中按 PR:N。
	needAuth := reNeedAuth.MatchString(evidence)

	// UI 不再全局默认 R。除 CSRF/XSS/upload 这类确实要受害者/浏览器参与的场景外，
	// 服务端发起的注入/越权都不需要人点，UI:N 才是默认值。各类在自己的分支里按需设 R。
	v := Vector{AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N"}

	switch category {
	case "cors":
		v.UI = "R" // 跨域读取要 victims 浏览器带凭据发起，UI:R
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

	case "rce":
		// 命令/代码执行：只要能证明命令真的跑起来了，读文件、改文件、打瘫服务
		// 是同一份能力带来的三个后果，C/I/A 同时成立，且溢出到宿主信任边界之外。
		v.UI = "N"
		if needAuth {
			v.PR = "L"
			add("执行点位于登录后接口，按需认证计 PR:L")
		}
		if execProven(evidence) {
			v.C, v.I, v.A = "H", "H", "H"
			add("证据显示命令已实际执行（回显/延时/外带任一），可读写任意数据并使服务不可用")
			if reCrossBoundary.MatchString(evidence) {
				v.S = "C"
				add("证据显示影响跨出本机/本系统（云元数据/内网横向/宿主），计 S:C")
			} else {
				miss("能证明越出当前系统边界的证据（云元数据/内网横向/宿主容器），才能计 S:C；本地 root 仍按 S:U")
			}
		} else {
			v.C = "L"
			miss("命令实际执行的证据（回显内容、延时差异或 dnslog/回连记录）")
			in.Downgrade = true
			add("仅识别为命令执行类，未见执行回显，按注入点未闭环保守给分")
		}

	case "deserialization":
		v.UI = "N"
		if reVictimAction.MatchString(evidence) {
			v.UI = "R"
			add("证据显示需要受害者打开/访问构造载体，计 UI:R")
		}
		if needAuth {
			v.PR = "L"
			add("反序列化入口位于登录后接口，按需认证计 PR:L")
		}
		if execProven(evidence) {
			v.C, v.I, v.A = "H", "H", "H"
			add("证据显示反序列化 payload 已触发执行，可读写任意数据并使服务不可用")
			if reCrossBoundary.MatchString(evidence) {
				v.S = "C"
				add("证据显示影响跨出当前系统边界，计 S:C")
			} else {
				miss("能证明越出当前系统边界的证据，才能计 S:C；本地执行仍按 S:U")
			}
		} else {
			v.C = "L"
			miss("反序列化触发成功的证据（命令回显、延时差异或外带回连）")
			in.Downgrade = true
			add("仅确认存在反序列化入口，未见触发结果")
		}

	case "xxe":
		v.UI = "N"
		if needAuth {
			v.PR = "L"
			add("XML 解析入口位于登录后接口，按需认证计 PR:L")
		}
		meta := strings.Contains(low, "169.254.169.254") || strings.Contains(low, "metadata")
		switch {
		case reFileRead.MatchString(evidence):
			v.C = "H"
			add("证据显示已读取服务器本地文件内容，机密性影响成立")
			if meta {
				v.S = "C"
				add("同时可经此访问云元数据接口，影响溢出到后续系统")
			}
		case meta:
			v.C = "H"
			v.S = "C"
			add("证据显示可经 XXE 访问云元数据/内网服务")
		case reDoS.MatchString(evidence):
			v.A = "H"
			add("证据显示实体膨胀导致资源耗尽，可用性影响成立")
			miss("读取本地文件内容的回显，才能主张机密性影响")
		default:
			v.C = "L"
			miss("读取到的本地文件内容（如 /etc/passwd、win.ini 片段）")
			in.Downgrade = true
			add("仅确认 XML 外部实体被解析，未见读取结果")
		}

	case "path_traversal":
		v.UI = "N"
		if needAuth {
			v.PR = "L"
			add("读取入口位于登录后接口，按需认证计 PR:L")
		}
		read := reFileRead.MatchString(evidence)
		write := reWriteStrong.MatchString(evidence)
		switch {
		case read:
			v.C = "H"
			add("证据显示已读取到服务器文件内容")
			if write {
				v.I = "H"
				add("同时确认可写入/覆盖服务器文件，完整性影响成立")
			}
		case write:
			v.I = "H"
			add("证据显示可写入/覆盖服务器文件，完整性影响成立")
			miss("读取文件内容的证据，才能主张机密性影响")
		default:
			v.C = "L"
			miss("读取到的文件内容（passwd/配置/密钥片段）或写入成功的记录")
			in.Downgrade = true
			add("仅确认路径参数可穿越，未见文件内容回显")
		}

	case "csrf":
		// CSRF 必须靠受害者浏览器发起，UI 恒为 R；影响主要落在完整性。
		v.UI = "R"
		hit := reCSRFHit.MatchString(evidence) || reWriteOK.MatchString(evidence) || reStateChangeOK.MatchString(evidence)
		if hit {
			v.I = "H"
			add("证据显示跨站请求已实际生效，完整性影响成立")
			if reAdminOp.MatchString(evidence) {
				v.S = "C"
				add("受影响操作落在管理端，影响溢出到后续系统")
			}
		} else {
			v.I = "L"
			miss("请求实际生效的证据（修改前后对比或业务侧确认）")
			in.Downgrade = true
			add("仅有 PoC 表单/构造请求，未见生效结果")
		}

	case "weak_credential":
		v.UI = "N"
		if reBrute.MatchString(evidence) {
			v.AC = "H"
			add("证据显示依靠字典/爆破尝试，攻击复杂度计 AC:H")
		}
		if reLoginOK.MatchString(evidence) {
			v.C = "H"
			v.I = "L"
			add("证据显示凭弱口令/默认口令成功登录，可直接读取业务数据（机密性 H）")
			// 完整性要单独看证据：单纯拿到 token/uid 只证明"能读"。
			// 只有明确进了后台、或有写/改操作的痕迹，才主张 I:H——不猜不抬。
			// 登录端点只证明能读，不证明能改：POST /login + 200 是会话建立，不是业务写入。
			writeTrace := !reAuthEndpoint.MatchString(evidence) &&
				(reWriteStrong.MatchString(evidence) || reWriteOK.MatchString(evidence) ||
					reStateChangeOK.MatchString(evidence))
			if strings.Contains(low, "后台") || strings.Contains(low, "管理") || writeTrace {
				v.I = "H"
				add("证据显示登录后进入后台或有写操作痕迹，完整性影响成立")
			} else {
				miss("登录后能篡改数据的证据（进入后台/写操作回显），才能主张 I:H；仅拿到 token 只证明可读")
			}
			if reCrossBoundary.MatchString(evidence) {
				v.S = "C"
				add("证据显示登录后影响跨出当前系统或租户，计 S:C")
			}
		} else {
			v.C = "L"
			miss("登录成功的响应（会话 token 或后台页面）")
			in.Downgrade = true
			add("仅识别为弱口令风险，未见登录成功证据")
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
		// 未授权访问（无需登录就能打）PR:N；越权（需用 A 的登录态访问 B 的资源）PR:L。
		// 以前一律 PR:L，把「未授权」也压成低一级，读到全量数据还卡在 6.8 中危。
		if !needAuth {
			v.PR = "N"
			add("证据未显示需要登录态，按未授权访问计 PR:N")
		}
		if realData {
			v.C = "H"
			// 读到他人数据不等于跨了安全域：同一个后台里 A 看 B 的订单，仍是 S:U。
			// 只有证据显示跨租户/跨系统（打到其它租户、内网其它服务），才够 S:C。
			if reCrossBoundary.MatchString(evidence) {
				v.S = "C"
				add("证据显示越权影响跨出租户/系统边界，计 S:C")
			} else {
				miss("跨出租户或系统边界的证据（影响其它租户/内网其它服务），才能计 S:C；同系统内越权按 S:U")
			}
			if needAuth {
				v.PR = "L"
			}
			add("证据显示越权拿到了他人业务数据")
		} else {
			if noAuth {
				// 明确被拒绝（401/403）：连数据都没碰到，C 必须是 N。
				// 否则「访问被拒」还会因为 UI:N 拿到 5.3 中危，属于凭空夸大危害。
				v.C = "N"
				add("证据显示请求被明确拒绝（401/403），未接触任何业务数据，机密性 N")
			} else {
				v.C = "L" // 接口暴露但没读到数据，按接口暴露降档
				miss("实际读到他人的数据（不能只凭返回 200 判定）")
			}
			if needAuth {
				v.PR = "L"
			}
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
		// 上传的影响取决于「传上去之后能干什么」：
		// 能执行 = 命令执行；能指定路径覆盖 = 任意写；只能传自己的文件 = 低完整性。
		v.C = "L"
		v.UI = "R"
		exec := execProven(evidence) ||
			strings.Contains(low, ".jsp") || strings.Contains(low, ".php") ||
			strings.Contains(low, ".jspx") || strings.Contains(low, "webshell")
		switch {
		case exec:
			v.S = "C"
			v.C, v.I, v.A = "H", "H", "H"
			add("证据显示上传的脚本可被解析执行，等同命令执行")
			if needAuth {
				v.PR = "L"
				add("上传入口位于登录后接口，按需认证计 PR:L")
			}
		case rePathOverride.MatchString(evidence):
			v.I = "H"
			add("证据显示上传路径可指定/可覆盖既有文件，完整性影响成立")
			miss("覆盖关键文件后的实际业务影响（配置被改、服务异常）")
		case reUploadOK.MatchString(evidence):
			v.I = "L"
			add("证据显示文件已成功写入服务器，但未见可执行或可覆盖既有文件")
			miss("上传后可被解析执行、或可覆盖既有文件的证据")
			in.Downgrade = true
		default:
			v.I = "L"
			miss("上传成功的响应与文件回显路径")
			in.Downgrade = true
			add("仅识别为上传点，未见写入成功的证据")
		}

	case "xss":
		v.UI = "R" // XSS 需要受害者浏览器执行脚本，UI:R
		v.C = "L"
		v.I = "L"
		if strings.Contains(low, "cookie") || strings.Contains(low, "document.domain") {
			v.C = "H"
			add("证据显示可读取 Cookie/敏感 DOM")
		} else {
			miss("可实际执行的证明（弹窗/窃取 Cookie 的 PoC 输出）")
		}

	default:
		// 未知类别：只按「有没有真实数据」给保守分。
		// 但可用性伤害是独立维度，拒绝服务类证据必须能落到 A 上，否则 DoS 永远低危。
		if reDoS.MatchString(evidence) {
			v.A = "H"
			add("证据显示可造成服务不可用（拒绝服务/资源耗尽）")
		}
		if realData {
			v.C = "H"
			v.S = "C"
			add("证据含真实业务数据")
		} else if v.A == "N" {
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
