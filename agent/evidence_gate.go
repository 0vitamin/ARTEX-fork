package agent

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
)

// 证据卫生门禁。
//
// 漏洞证据里出现的 IP，必须是能证明「目标服务器」的公网地址。虚拟网卡 / 内网 /
// 保留段地址不能当目标证据：TUN 模式（Clash/mihomo 等）会把域名劫持到 198.18.0.0/15
// 的 fake-ip，这个地址只说明本机内核把请求送进了虚拟网卡，跟目标机房没有任何关系。
// 拿它写进报告，等于拿自己的网卡地址当目标 IP，审核一眼就废。
//
// 例外：内网靶场。设 ARTEX_ALLOW_PRIVATE_EVIDENCE=1 全局放开（整套部署测内网时用）。

// privateEvidenceAllowed 判断是否放行内网地址。默认不放行。
func privateEvidenceAllowed() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_EVIDENCE"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// forbiddenCIDR 是不允许作为目标证据的网段，附带人话说明。
var forbiddenCIDR = []struct {
	net   *net.IPNet
	label string
}{
	{mustCIDR("198.18.0.0/15"), "TUN/Clash 虚拟网卡段（fake-ip）"},
	{mustCIDR("10.0.0.0/8"), "内网 A 段"},
	{mustCIDR("172.16.0.0/12"), "内网 B 段"},
	{mustCIDR("192.168.0.0/16"), "内网 C 段"},
	{mustCIDR("127.0.0.0/8"), "本机回环"},
	{mustCIDR("169.254.0.0/16"), "链路本地（IPv4）"},
	{mustCIDR("100.64.0.0/10"), "运营商级 NAT（CGNAT）"},
	{mustCIDR("0.0.0.0/8"), "未指定地址"},
	{mustCIDR("192.0.2.0/24"), "文档示例段 TEST-NET-1"},
	{mustCIDR("198.51.100.0/24"), "文档示例段 TEST-NET-2"},
	{mustCIDR("203.0.113.0/24"), "文档示例段 TEST-NET-3"},
	{mustCIDR("240.0.0.0/4"), "保留段"},
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("evidence_gate: 非法 CIDR " + s)
	}
	return n
}

// ipv4Re 抓证据文本里的 IPv4。带端口/端口逗号的由调用方先剔除。
var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// HasMeaningfulEvidenceIP 判断文本里有没有「足以证明目标服务器」的公网 IP。
func HasMeaningfulEvidenceIP(text string) bool {
	for _, ip := range extractIPs(text) {
		if ForbiddenIPReason(ip) == "" {
			return true
		}
	}
	return false
}

// extractIPs 提取文本中所有可解析的 IP（IPv4 + 方括号 IPv6），去重保序。
func extractIPs(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range ipv4Re.FindAllString(text, -1) {
		ip := net.ParseIP(m)
		if ip == nil || ip.To4() == nil {
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ForbiddenIPReason 判定单个 IP 是否禁用作目标证据。
// 返回空字符串表示放行；否则返回人话原因。
func ForbiddenIPReason(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	if ip.IsUnspecified() {
		return "未指定地址"
	}
	if ip.IsLoopback() {
		return "本机回环地址"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "链路本地地址"
	}
	if ip.IsPrivate() {
		if ip.To4() != nil {
			return "内网地址"
		}
		return "内网地址（IPv6 ULA）"
	}
	for _, f := range forbiddenCIDR {
		if f.net.Contains(ip) {
			return f.label
		}
	}
	return ""
}

// CheckEvidenceTargets 检查证据文本，返回「不能作为目标证据的 IP」清单。
// 只有全部 IP 都不合格时才拒绝——证据里同时出现公网 IP 和本机回环是正常的
// （比如本地搭的验证环境 + 目标真实响应），这种情况放行，但会把本机地址挑出来提醒。
type EvidenceIPIssue struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
}

// zeroIPIssues 是空切片的共享实例，避免 nil 与非 nil 空切片在 JSON 里表现不一致。
var zeroIPIssues []EvidenceIPIssue

// ValidateEvidenceIPs 校验证据。返回 (阻断原因, 提醒清单)。
// 阻断原因非空时调用方必须拒绝落库。
func ValidateEvidenceIPs(evidence string) (block string, warnings []EvidenceIPIssue) {
	if privateEvidenceAllowed() {
		return "", nil
	}
	ips := extractIPs(evidence)
	if len(ips) == 0 {
		return "", nil // 没有 IP 的证据（TCP 服务名、报错文本等）不走这条门禁
	}
	bad := make([]EvidenceIPIssue, 0, len(ips))
	good := 0
	for _, s := range ips {
		if r := ForbiddenIPReason(s); r != "" {
			bad = append(bad, EvidenceIPIssue{IP: s, Reason: r})
		} else {
			good++
		}
	}
	if len(bad) == 0 {
		return "", nil
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i].IP < bad[j].IP })
	if good > 0 {
		// 有真实公网 IP 兜底，只提醒不阻断
		return "", bad
	}
	var b strings.Builder
	b.WriteString("证据里没有任何可用于证明目标服务器的公网 IP，登记已拒绝。问题地址：")
	for i, it := range bad {
		if i > 0 {
			b.WriteString("；")
		}
		fmt.Fprintf(&b, "%s（%s）", it.IP, it.Reason)
	}
	b.WriteString("。")
	for _, it := range bad {
		if strings.Contains(it.Reason, "虚拟网卡") {
			b.WriteString(" 198.18.x.x 是 Clash/TUN 的 fake-ip，只能说明本机把域名送进了虚拟网卡，跟目标机房无关。")
			break
		}
	}
	b.WriteString("请用真实公网 IP 复验后重报（例：dig +short <目标域名> @223.5.5.5，或看服务器真实响应头里的地址）。")
	return b.String(), nil
}
