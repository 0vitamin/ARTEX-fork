package db

import "testing"
import "strings"

func TestDedupKeyMergeSameCORS(t *testing.T) {
	evA := "GET https://mall.bilibili.com/mall-c/order/payinfo HTTP/1.1\nOrigin: https://evil.example.com\nAccess-Control-Allow-Origin: https://evil.example.com"
	evB := "POST https://api.bilibili.com/x/another HTTP/1.1\nAccess-Control-Allow-Origin: https://evil.example.com\nAccess-Control-Allow-Credentials: true"
	a := DedupKey("cors", "跨域读取", evA, "ACAO 反射", "")
	b := DedupKey("cors", "CORS 配置不当", evB, "ACAO 回显", "")
	if a == "" || b == "" {
		t.Fatalf("key 不应为空: %q %q", a, b)
	}
	if a != b {
		t.Fatalf("同类别同主域的 CORS 应并: %q != %q", a, b)
	}
}

func TestDedupKeyKeepsDifferentDomain(t *testing.T) {
	a := DedupKey("cors", "跨域读取", "Origin: https://evil.example.com\nhttps://mall.bilibili.com/x", "", "")
	b := DedupKey("cors", "跨域读取", "Origin: https://evil.example.com\nhttps://api.biligame.com/y", "", "")
	if a == b {
		t.Fatalf("biligame.com 不该并进 bilibili.com: %q", a)
	}
}

func TestDedupKeySplitsByPath(t *testing.T) {
	a := DedupKey("sqli", "SQL 注入", "GET https://secure.bilibili.com/user/info?id=1 HTTP/1.1", "", "")
	b := DedupKey("sqli", "SQL 注入", "GET https://secure.bilibili.com/deposit/list?id=1 HTTP/1.1", "", "")
	if a == b {
		t.Fatalf("不同接口的注入不该并: %q", a)
	}
}

func TestDedupKeyIgnoresAttackerDomain(t *testing.T) {
	// 证据里攻击者域名常出现更多次，不能把指纹带偏
	ev := "Origin: https://evil.example.com\nReferer: https://evil.example.com/\nGET https://mall.bilibili.com/mall-c/order/payinfo HTTP/1.1\nhttps://evil.example.com:8443/poc"
	if k := DedupKey("cors", "跨域读取", ev, "ACAO 回显 evil.example.com", ""); !strings.Contains(k, "|bilibili.com|") {
		t.Fatalf("应归到 bilibili.com, got %q", k)
	}
}

func TestDedupKeySkipsGeneric(t *testing.T) {
	if k := DedupKey("啥也不是", "未知", "https://x.example.com/a/b", "", ""); k != "" {
		t.Fatalf("类别拿不准不该参与归并, got %q", k)
	}
}

func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"mall.bilibili.com":   "bilibili.com",
		"api.biligame.com":    "biligame.com",
		"a.b.example.com.cn":  "example.com.cn",
		"https://x.example.io/p": "example.io",
		"127.0.0.1":           "127.0.0.1",
		"localhost":           "",
	}
	for in, want := range cases {
		if got := RegistrableDomain(in); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
