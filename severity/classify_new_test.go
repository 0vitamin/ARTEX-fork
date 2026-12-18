package severity

import "testing"

// ===== 六个新大类 + 可用性指标 =====

func TestNormalizeCategory_NewClasses(t *testing.T) {
	cases := map[string]string{
		"命令执行":          "rce",
		"远程代码执行 RCE":   "rce",
		"命令注入":          "rce",
		"Fastjson 反序列化": "deserialization",
		"Java 反序列化漏洞":  "deserialization",
		"XXE 外部实体注入":   "xxe",
		"XML 外部实体":     "xxe",
		"任意文件读取":      "path_traversal",
		"目录穿越":         "path_traversal",
		"文件包含":         "path_traversal",
		"CSRF 跨站请求伪造":  "csrf",
		"弱口令":          "weak_credential",
		"管理员默认口令爆破":   "weak_credential",
		"SQL 注入":        "sqli", // 兜底仍生效
	}
	for in, want := range cases {
		if got := NormalizeCategory(in, ""); got != want {
			t.Errorf("%q 应归为 %s，得到 %s", in, want, got)
		}
	}
}

func TestInfer_RCEWithExecProofIsCritical(t *testing.T) {
	ev := `POST /api/run HTTP/1.1
cmd=id
响应：
uid=0(root) gid=0(root) groups=0(root)`
	in := Infer("命令执行", "", ev, "high")
	if in.Level != LevelCritical || in.Score < 9.0 {
		t.Fatalf("root 命令回显应为 critical 9.8 档，得到 %s（%.1f）", in.Level, in.Score)
	}
	if in.Vector.A != "H" || in.Vector.I != "H" || in.Vector.C != "H" {
		t.Fatalf("RCE 应 C/I/A 全 H 且可用性被救活，实际向量 %s", in.Vector.String())
	}
	if in.Vector.S != "U" {
		t.Fatalf("本地 root 命令回显仍是同一安全域，应 S:U（跨边界才 S:C），实际 %s", in.Vector.String())
	}
}

func TestInfer_RCEWithTimeBlindIsHigh(t *testing.T) {
	// 延时盲注能执行 sleep，就具备完整执行能力，同样 C/I/A 全 H + S:C。
	// 只是需登录 → PR:L，分数略降到高危档。
	ev := `需登录后台
POST /api/ping HTTP/1.1
Cookie: SESSDATA=***
host=127.0.0.1;sleep 5
响应延时 5000ms`
	in := Infer("命令注入", "", ev, "high")
	if in.Level.Rank() < LevelHigh.Rank() {
		t.Fatalf("可执行 sleep 的命令注入应为 high 以上，得到 %s（%.1f）", in.Level, in.Score)
	}
	if in.Vector.PR != "L" {
		t.Fatalf("登录后接口应 PR:L，实际 %s", in.Vector.String())
	}
	if in.Vector.A != "H" {
		t.Fatalf("命令执行可用性必须 H，实际 %s", in.Vector.String())
	}
}

func TestInfer_RCEWithoutProofDowngrades(t *testing.T) {
	in := Infer("命令执行", "", "POST /api/run cmd=whoami（未拿到回显）", "critical")
	if in.Level.Rank() >= LevelHigh.Rank() {
		t.Fatalf("无执行回显不该给高危，得到 %s", in.Level)
	}
	if !in.Downgrade || len(in.Missing) == 0 {
		t.Fatal("证据未闭环应标降档并给出缺项")
	}
}

func TestInfer_DeserializationWithProofIsCritical(t *testing.T) {
	ev := `POST /api/deserialize HTTP/1.1
data=rO0ABXNy...  (ysoserial payload)
响应：uid=0(root) gid=0(root)`
	in := Infer("Fastjson 反序列化", "", ev, "high")
	if in.Level != LevelCritical {
		t.Fatalf("反序列化触发 RCE 应为 critical，得到 %s（%.1f）", in.Level, in.Score)
	}
	if in.Vector.A != "H" {
		t.Fatalf("反序列化 RCE 可用性必须 H，实际 %s", in.Vector.String())
	}
}

func TestInfer_XXEReadFileIsHigh(t *testing.T) {
	ev := `POST /xml HTTP/1.1
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
响应：
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin`
	in := Infer("XXE", "", ev, "high")
	if in.Vector.C != "H" {
		t.Fatalf("读到 /etc/passwd 应机密性 H，实际 %s", in.Vector.String())
	}
	if in.Level.Rank() < LevelHigh.Rank() {
		t.Fatalf("XXE 读文件应为 high 以上，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_PathTraversalReadIsHigh(t *testing.T) {
	ev := `GET /download?file=../../../etc/passwd
响应：
root:x:0:0:root:/root:/bin/bash`
	in := Infer("任意文件读取", "", ev, "high")
	if in.Vector.C != "H" {
		t.Fatalf("读到 passwd 应机密性 H，实际 %s", in.Vector.String())
	}
	if in.Level.Rank() < LevelHigh.Rank() {
		t.Fatalf("任意文件读取应为 high 以上，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_CSRFActionIsMedium(t *testing.T) {
	ev := `CSRF POC 成功，管理员后台密码被修改为 attacker123`
	in := Infer("CSRF", "", ev, "critical")
	if in.Vector.I != "H" || in.Vector.UI != "R" {
		t.Fatalf("CSRF 生效应 I:H + UI:R，实际 %s", in.Vector.String())
	}
	// 打到管理端 → S:C + I:H + UI:R = 7.4 high，属正常。
	if in.Level.Rank() < LevelHigh.Rank() {
		t.Fatalf("CSRF 改管理端密码应为 high 以上，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_WeakCredentialLoginSuccessIsHigh(t *testing.T) {
	ev := `管理员弱口令 admin/admin
爆破成功，登录成功，获取到 session`
	in := Infer("弱口令", "", ev, "high")
	if in.Vector.AC != "H" {
		t.Fatalf("爆破应 AC:H，实际 %s", in.Vector.String())
	}
	// 登录成功证明能读能改（C/I:H），但没 DoS 证据就不填 A——「不猜」纪律。
	if in.Vector.C != "H" || in.Vector.I != "H" {
		t.Fatalf("登录成功应 C/I:H，实际 %s", in.Vector.String())
	}
	if in.Level.Rank() < LevelHigh.Rank() {
		t.Fatalf("弱口令进后台应为 high 以上，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_UploadExecIsCritical(t *testing.T) {
	ev := `上传 shell.jsp 成功
访问 /uploads/shell.jsp?cmd=id
uid=0(root) gid=0(root)`
	in := Infer("任意文件上传", "", ev, "high")
	if in.Vector.A != "H" || in.Level != LevelCritical {
		t.Fatalf("可执行 webshell 等同 RCE，应 critical + A:H，得到 %s（%.1f）%s", in.Level, in.Score, in.Vector.String())
	}
}

func TestInfer_UploadNoExecNoOverrideIsLow(t *testing.T) {
	// 这是之前的 bug：无条件 I:H。现在应回退到低危 + Missing。
	ev := `上传 test.txt 成功，文件已落盘`
	in := Infer("文件上传", "", ev, "high")
	if in.Level.Rank() > LevelMedium.Rank() {
		t.Fatalf("只写入普通文件不该超中危，得到 %s（%.1f）", in.Level, in.Score)
	}
	if in.Vector.I == "H" {
		t.Fatalf("无执行/覆盖证据不该给 I:H，实际 %s", in.Vector.String())
	}
	if !in.Downgrade {
		t.Fatal("仅上传成功应标降档")
	}
}

func TestInfer_GenericDoSSetsAvailability(t *testing.T) {
	// 救活可用性：未知类别的 DoS 证据必须落到 A:H，不能永远低危。
	ev := `GET /api/heavy?n=999999999
服务cpu打满，内存耗尽 OOMKilled，服务不可用`
	in := Infer("拒绝服务", "", ev, "low")
	if in.Vector.A != "H" {
		t.Fatalf("DoS 证据应让可用性 A:H，实际 %s", in.Vector.String())
	}
	if in.Level.Rank() < LevelMedium.Rank() {
		t.Fatalf("A:H 后应至少中危，得到 %s（%.1f）", in.Level, in.Score)
	}
}

// ==== 精度修复回归锁（2026-12-18，来自 20 条典型证据探针）====

func TestInfer_LocalRootRCEIsNotScopeChanged(t *testing.T) {
	// 本地拿到 root 只是同一安全域内的最高权限，CVSS 里仍是 S:U。
	// 以前无条件 S:C 把每个 RCE 顶到 10.0，分数虚高到没人信。
	in := Infer("RCE", "", `POST /api/run HTTP/1.1 200 OK
uid=0(root) gid=0(root)`, "critical")
	if in.Vector.S != "U" {
		t.Fatalf("本地 root 回显仍是同一安全域，应 S:U，实际 %s", in.Vector.String())
	}
	if in.Score >= 10.0 {
		t.Fatalf("本地 root 不该是满分的跨域 RCE，得到 %.1f", in.Score)
	}
}

func TestInfer_UnauthorizedReadIsHighNotMedium(t *testing.T) {
	// 未授权访问（无需登录）读到全量用户数据：PR:N，7.5 高危。
	// 以前一律 PR:L 把未授权也压成 6.8 中危，明明该高危却卡在 medium 线下。
	in := Infer("未授权访问", "", `GET /api/users
[{"uid":1,"phone":"13900001111"},{"uid":2,"phone":"13900002222"}]`, "high")
	if in.Vector.PR != "N" {
		t.Fatalf("未授权场景应 PR:N，实际 %s", in.Vector.String())
	}
	if in.Level.Rank() < LevelHigh.Rank() {
		t.Fatalf("未授权读到全量数据应为 high，得到 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_DeniedAccessIsNoImpact(t *testing.T) {
	// 明确被拒绝（401/403）：连数据都没碰到，C 必须是 N。
	// UI 改成 N 后这里最容易回归成 5.3 中危，属于凭空夸大危害。
	in := Infer("未授权访问", "", `GET /api/admin/users
HTTP/1.1 403 Forbidden`, "high")
	if in.Vector.C != "N" || in.Level != LevelNone {
		t.Fatalf("访问被拒应零影响 none，实际 %s（%.1f）", in.Level, in.Score)
	}
}

func TestInfer_WeakCredentialLoginIsNotWrite(t *testing.T) {
	// 弱口令登录成功：POST /login + token + 200 只证明"能读"。
	// 登录端点本身不是业务写操作，不能因为 reStateChangeOK 白送 I:H 顶到严重。
	in := Infer("弱口令", "", `POST /login HTTP/1.1 200 OK
{"token":"eyJhbGci","uid":1001}`, "medium")
	if in.Vector.I == "H" {
		t.Fatalf("只有登录+token 证据不是业务写操作，不该 I:H，实际 %s", in.Vector.String())
	}
	if in.Score >= 9.0 {
		t.Fatalf("纯登录读证据不该到严重档，得到 %.1f", in.Score)
	}
}
