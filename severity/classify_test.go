package severity

import (
	"strings"
	"testing"
)

const corsHeaders = `Origin: https://evil.example.com
Access-Control-Allow-Origin: https://evil.example.com
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, POST, PUT, DELETE`

// 真实场景：pay/mall 那条，只有响应头回显，请求未带 Cookie 返回"系统异常"。
const corsNoData = corsHeaders + `

请求（未携带 Cookie）：
GET /x/order/payinfo HTTP/1.1
Host: pay.bilibili.com
Origin: https://evil.example.com

响应：
HTTP/1.1 200 OK
{"code":80150010,"message":"系统异常","ttl":1}`

// 闭环场景：带登录态真正读到了业务字段。
const corsWithData = corsHeaders + `

请求（携带受害者 Cookie）：
GET /x/order/payinfo HTTP/1.1
Host: pay.bilibili.com
Origin: https://evil.example.com
Cookie: SESSDATA=***

响应：
HTTP/1.1 200 OK
{"code":0,"data":{"order_id":"2026121700123456","amount":648.00,"phone":"13812345678"}}`

func TestInfer_CORSWithoutDataIsMedium(t *testing.T) {
	in := Infer("CORS 配置缺陷", "pay 跨域携带凭据", corsNoData, "high")
	if in.Level == LevelHigh || in.Level == LevelCritical {
		t.Fatalf("没拿到数据不该是 %s，实际 %s（分数 %.1f）", in.Level, in.Level, in.Score)
	}
	if in.Level != LevelMedium {
		t.Fatalf("期望 medium，得到 %s（分数 %.1f）", in.Level, in.Score)
	}
	if len(in.Missing) == 0 {
		t.Fatal("必须告诉用户还缺什么证据")
	}
	if !strings.Contains(strings.Join(in.Missing, "|"), "读取业务数据") {
		t.Fatalf("缺项应提到读取业务数据，实际 %v", in.Missing)
	}
}

func TestInfer_CORSWithDataIsHigh(t *testing.T) {
	in := Infer("CORS 配置缺陷", "pay 跨域携带凭据", corsWithData, "high")
	if in.Level != LevelHigh {
		t.Fatalf("读到真实业务数据应为 high，得到 %s（%.1f）", in.Level, in.Score)
	}
	if len(in.Missing) != 0 {
		t.Fatalf("证据已闭环，不该有缺项: %v", in.Missing)
	}
}

func TestInfer_CORSWithNotLoggedInDowngrades(t *testing.T) {
	ev := corsHeaders + `
响应：
HTTP/1.1 200 OK
{"code":-101,"message":"账号未登录"}`
	in := Infer("CORS", "", ev, "high")
	if in.Level != LevelMedium {
		t.Fatalf("明确未登录必须是中危以下，得到 %s", in.Level)
	}
}

func TestInfer_CORSComboCannotRaiseLowReport(t *testing.T) {
	// worker 只报了 low，但证据其实闭环：系统应给出 high，不跟着低报。
	in := Infer("CORS 配置缺陷", "", corsWithData, "low")
	if in.Level != LevelHigh {
		t.Fatalf("证据支持高危时不该被低报拉低，得到 %s", in.Level)
	}
}

func TestInfer_SubdomainTakeover(t *testing.T) {
	ev := `dig +short stat.bilibili.com @223.5.5.5
42.121.54.103
www.xiqu924.com -> 42.121.54.103
openssl s_client -connect 42.121.54.103:443 -servername stat.bilibili.com
subject=CN = xiqu924.com
issuer=C=US, O=Let's Encrypt, CN=R3`
	in := Infer("子域接管", "stat.bilibili.com 被接管", ev, "medium")
	if in.Level != LevelHigh {
		t.Fatalf("DNS+证书双证应为 high，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_SubdomainDNROnly(t *testing.T) {
	ev := `dig +short stat.example.com
1.2.3.4`
	in := Infer("子域接管", "", ev, "high")
	if in.Level == LevelHigh || in.Level == LevelCritical {
		t.Fatalf("只有 DNS 指向不该给高危，得到 %s", in.Level)
	}
}

func TestInfer_AuthzWithoutData(t *testing.T) {
	in := Infer("越权访问", "订单接口未鉴权", "GET /api/order/123 返回 200", "high")
	if in.Level.Rank() >= LevelHigh.Rank() {
		t.Fatalf("只返回 200 不给高危，得到 %s", in.Level)
	}
}

func TestInfer_AuthzWithOthersData(t *testing.T) {
	in := Infer("水平越权", "", `GET /api/user/9999
{"uid":9999,"phone":"13900001111","balance":88.5}`, "high")
	// 越权读到他人数据：CVSS 6.8（需要账号 → PR:L），公式算就是中危。
	// SRC 业务口径常上调高危，那是人工判断；代码只把技术分算准并在 reasons 里提示。
	if in.Level != LevelMedium || in.Score < 6.0 {
		t.Fatalf("拿到他人数据应为 medium 6.8 档，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_InfoLeakStack(t *testing.T) {
	in := Infer("信息泄露", "Node.js 堆栈泄露", "Error: boom\n    at /app/server.js:42:11\n    at node_modules/express/lib/router.js:1", "low")
	if in.Level.Rank() > LevelMedium.Rank() {
		t.Fatalf("堆栈泄露不该超中危，得到 %s", in.Level)
	}
}

func TestNormalizeCategory(t *testing.T) {
	cases := map[string]string{
		"CORS配置缺陷 (CRLF)":          "cors",
		"跨源资源共享配置错误":               "cors",
		"SQL 注入":                   "sqli",
		"水平越权":                     "authz",
		"子域名接管":                    "subdomain_takeover",
		"Prometheus /metrics 信息泄露": "info_leak",
		"任意文件上传":                   "upload",
	}
	for in, want := range cases {
		if got := NormalizeCategory(in, ""); got != want {
			t.Errorf("%q 应归为 %s，得到 %s", in, want, got)
		}
	}
}
