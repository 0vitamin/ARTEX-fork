package db

import (
	"fmt"
	"hash/fnv"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/severity"
)

// 同型漏洞归并。
//
// 为什么要在代码里做：AI 换个说法就能把同一个 CORS 配置问题报成三条 ——
// "跨域资源读取"、"ACAO 反射"、"CORS 配置不当"，报告里就是三份一模一样的玩意。
// 靠提示词让 AI 自己别重复没用，得在落库时给记录算指纹。
//
// 指纹 = 归一类别 | 可注册主域 | 特征签名
//   - 归一类别：把 AI 的各种叫法收敛到固定词表（severity.NormalizeCategory）
//   - 主域：bilibili.com 和 biligame.com 是两个域，不并 —— 宁可漏并不错并
//   - 特征签名：CORS 这类同域基本是同一套响应头策略问题，固定写成 policy；
//     其它类别按证据里的接口路径集合取 hash，路径不同就说明是不同漏洞
//
// 命中指纹的处理：新记录照样落库（证据不能丢），但挂 canonical_id 指向最早那条，
// status 置为 duplicate。报告只写主条目，重复条目在页面里能点回主条目、也能手工拆开。

// dedupRe 用于从证据里挑出候选域名。
var dedupRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|cc|tv|me|info|biz|xyz|top|site|online|club|shop|vip|app|dev|cloud|tech|co|jp|kr|us|uk|hk|tw|sg|de|fr|ru)\b`)

// pathRe 抽出证据里的接口路径，用来区分"同域不同接口"。
var (
	urlRe        = regexp.MustCompile(`(?i)https?://[^\s"'<>()\[\],;]+`)
	methodPathRe = regexp.MustCompile(`(?i)(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[^\s"'?]+)`)
)

// DedupKey 生成归并指纹。host 传资产域名时优先用它，为空则从证据里猜。
func DedupKey(vulnClass, name, evidence, summary, host string) string {
	cls := severity.NormalizeCategory(vulnClass, name)
	dom := RegistrableDomain(host)
	if dom == "" {
		dom = domainFromText(evidence + "\n" + summary + "\n" + name)
	}
	if !isMergeableCategory(cls) || dom == "" {
		return "" // 类别拿不准或域都找不到，不参与归并
	}
	return fmt.Sprintf("%s|%s|%s", cls, dom, signatureFor(cls, evidence, name))
}

// isMergeableCategory 只有能明确收敛的类别才做归并。
// generic 归不到具体类别，硬并会把不相干的漏洞缝在一起。
func isMergeableCategory(cls string) bool {
	switch cls {
	case "cors", "sqli", "authz", "subdomain_takeover":
		return true
	}
	return false
}

// signatureFor 给同一类别内部的细分指纹。
// CORS / 子域接管同域基本都是同根因，签名固定；其余按接口路径集合区分。
func signatureFor(cls, evidence, name string) string {
	switch cls {
	case "cors":
		return "policy" // 同一站点大概率是同一套 CORS 配置
	case "subdomain_takeover":
		return "dns" // 同一站点只会被同一个第三方服务接管
	}
	paths := extractPaths(evidence)
	if len(paths) == 0 {
		paths = extractPaths(name)
	}
	if len(paths) == 0 {
		return "generic"
	}
	return hashShort(strings.Join(paths, ","))
}

func extractPaths(text string) []string {
	set := map[string]struct{}{}
	add := func(p string) {
		if k := strings.IndexAny(p, "?#"); k >= 0 {
			p = p[:k]
		}
		// 路径必须有两段以上才有区分度，/ 和 /api 这种太泛
		if strings.Count(p, "/") < 2 {
			return
		}
		set[strings.ToLower(p)] = struct{}{}
	}
	for _, u := range urlRe.FindAllString(text, -1) {
		if p := pathOfURL(u); p != "" {
			add(p)
		}
	}
	for _, m := range methodPathRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// pathOfURL 从完整 URL 里切出 path（去掉 scheme://host）。
func pathOfURL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexByte(u, '/'); i >= 0 {
		return u[i:]
	}
	return ""
}

func hashShort(s string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%08x", h.Sum64()>>32)
}

// RegistrableDomain 取可注册主域（eTLD+1）。
// 目的只有一个：让 bilibili.com 与 api.bilibili.com 归到一起，
// 又不能让 biligame.com 与 bilibili.com 被误并。
func RegistrableDomain(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return ""
	}
	if i := strings.Index(host, "://"); i >= 0 { // 剥掉 scheme
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, ":/"); i >= 0 { // 剥掉端口和路径
		host = host[:i]
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 { // user:pass@ 前缀
		host = host[at+1:]
	}
	if net.ParseIP(host) != nil {
		return host // IP 原样用
	}
	parts := strings.Split(strings.Trim(host, "."), ".")
	if len(parts) < 2 {
		return ""
	}
	// 常见二级后缀：取三段
	twoLevel := map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
		"co.uk": true, "org.uk": true, "ac.uk": true,
		"com.hk": true, "com.tw": true, "com.sg": true, "com.au": true,
		"co.jp": true, "co.kr": true, "com.br": true,
		"github.io": true, "vercel.app": true, "netlify.app": true, "pages.dev": true,
	}
	last2 := strings.Join(parts[len(parts)-2:], ".")
	if twoLevel[last2] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return last2
}

// noiseDomain 是证据里常见的"不是目标"的域名：示例域、攻击者自建域、测试占位。
// 不排掉它们，攻击者在证据里多写几次自己的域名就能把归并指纹带偏。
var noiseDomain = map[string]bool{
	"example.com": true, "example.org": true, "example.net": true,
	"test.com": true, "domain.com": true, "yoursite.com": true,
	"localhost": true, "invalid": true, "local": true,
}

// noiseLabel 出现在主机名里基本就是攻击侧/占位，不当目标。
var noiseLabel = regexp.MustCompile(`(?i)(^|\.)(evil|attacker|attacker-controlled|poc|payload|exploit|hacker|malicious|test|tests|demo|sandbox|foo|bar|baz)(\.|$)`)

// domainFromText 从一段文本里挑出最像目标的注册域。
// 出现次数最多的优先，次数相同取更长的（更具体）。
func domainFromText(text string) string {
	low := strings.ToLower(text)
	counts := map[string]int{}
	for _, m := range dedupRe.FindAllString(low, -1) {
		if noiseLabel.MatchString(m) {
			continue
		}
		d := RegistrableDomain(m)
		if d == "" || noiseDomain[d] {
			continue
		}
		if strings.Contains(d, "-") && len(d) < 6 {
			continue
		}
		counts[d]++
	}
	best, bestN := "", 0
	for d, n := range counts {
		if n > bestN || (n == bestN && len(d) > len(best)) {
			best, bestN = d, n
		}
	}
	return best
}
