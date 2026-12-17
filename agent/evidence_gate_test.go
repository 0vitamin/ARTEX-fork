package agent

import "testing"

func TestValidateEvidenceIPs_BlocksFakeIPOnly(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_EVIDENCE", "")
	cases := []struct {
		name     string
		evidence string
		block    bool
	}{
		{"TUN fake-ip 单独出现", "stat.bilibili.com 解析到 198.18.18.50，证书 CN=xiqu924.com", true},
		{"回环", "curl http://127.0.0.1:8080/admin", true},
		{"内网 C 段", "目标 192.168.174.80 开放 8787", true},
		{"内网 A 段", "10.1.2.3:5432 弱口令", true},
		{"unreachable 保留段", "connect to 0.0.0.0:80", true},
		{"真实公网", "42.121.54.103 返回 CN=xiqu924.com", false},
		{"无 IP 文本", "TCP 22 端口返回 SSH-2.0-OpenSSH_8.9", false},
		{"公网+回环混合只提醒", "远端 42.121.54.103，本地复现 127.0.0.1", false},
	}
	for _, c := range cases {
		block, warns := ValidateEvidenceIPs(c.evidence)
		if c.block && block == "" {
			t.Errorf("%s: 应该阻断但放行了", c.name)
		}
		if !c.block && block != "" {
			t.Errorf("%s: 不该阻断但拦了: %s", c.name, block)
		}
		if c.name == "公网+回环混合只提醒" && len(warns) == 0 {
			t.Errorf("%s: 应该给出提醒", c.name)
		}
	}
}

func TestValidateEvidenceIPs_AllowOverride(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_EVIDENCE", "1")
	if block, _ := ValidateEvidenceIPs("目标 192.168.1.10 弱口令"); block != "" {
		t.Fatalf("内网靶场开关打开后不该拦: %s", block)
	}
}

func TestForbiddenIPReason(t *testing.T) {
	if r := ForbiddenIPReason("198.18.18.50"); r == "" {
		t.Fatal("198.18.18.50 必须被判为禁用")
	}
	if r := ForbiddenIPReason("8.8.8.8"); r != "" {
		t.Fatalf("8.8.8.8 应放行，得到 %q", r)
	}
	if r := ForbiddenIPReason("100.64.5.5"); r == "" {
		t.Fatal("CGNAT 段必须被判为禁用")
	}
}
