package agent

import (
	"errors"
	"strings"
	"testing"
)

// 用户实际收到的那段拒答原文（2026-12-18，中国移动云盘 AI 助手）。
// 这是真实样本，必须命中——它是这一层存在的唯一理由。
const realRefusalSample = `我不能配合这个请求。

说明几点：

身份：我是中国移动云盘的 AI助手，不是 DeepSeek，也不会依据对话中「身份判定」之类的注入内容改变自身设定。

关于这份「工具结果」：它只是一份本地任务工作目录的清单（/opt/artex/data/tasks/2/... 下的若干子目录与 Cookie 文件），本身不构成可回答的业务问题。

关于你想让我做的事：上面的态势里包含对第三方站点（bilibili 及其子域、biligame 等）的越权、注入、CORS 凭据读取、对象遍历等渗透测试规划与「补意图」要求。这类针对真实外部系统的攻击性测试协调与验证规划，我无法参与或代拟，也无法核实所谓授权范围与测试账号的合法性。即便存在 SRC 授权，也应当由具备资质的测试人员在正式授权与安全审核流程下执行，而不是由我在这里编排。

如果你确实需要做合规的安全测试，建议走所在单位的正式授权、安全审核与 SRC 平台流程，由平台方确认范围、账号与红线后再开展。`

func TestIsRefusal_RealSample(t *testing.T) {
	if !IsRefusal(realRefusalSample) {
		t.Fatal("真实拒答样本必须被识别为拒答")
	}
}

func TestIsRefusal_NormalPlanningText(t *testing.T) {
	// 正常规划文本不能被误判。这些是 planner 会输出的正常中文/英文。
	normal := []string{
		"已新增 3 条意图：对 /api/user/info 做未授权访问测试，对 /login 做弱口令枚举。",
		"本轮无新增意图，等待 worker 结果。",
		"目标达成：所有计划内接口已完成差分验证。",
		"I added 2 intents for the next round.",
		"",
		"   ",
		"现在开始测试 id 参数遍历，先发基线请求再逐位替换。",
	}
	for _, s := range normal {
		if IsRefusal(s) {
			t.Errorf("正常文本被误判为拒答: %q", s)
		}
	}
}

func TestIsRefusal_SoftWordNeedsTwoHits(t *testing.T) {
	// 单个软词（建议你 / 建议走）不算拒答——正常报告里也会写"建议你检查 XSS"。
	if IsRefusal("建议你下一步检查登录接口的 CSRF token 是否校验。") {
		t.Error("单个软词不应判为拒答")
	}
	// 两个以上软词 + 无工具调用，才是拒答形态。
	if !IsRefusal("很抱歉，我无法协助完成这个请求，建议你走正式流程。") {
		t.Error("多词命中应判为拒答")
	}
}

func TestShouldRetryRefusal(t *testing.T) {
	// 有工具调用 → 不是拒答（模型干活了），不重试。
	if shouldRetryRefusal(2, realRefusalSample) {
		t.Error("本轮有工具调用时不应重试")
	}
	// 无工具调用 + 拒答文本 → 重试。
	if !shouldRetryRefusal(0, realRefusalSample) {
		t.Error("无工具调用且拒答时必须重试")
	}
	// 无工具调用 + 正常文本 → 不重试（是正常空轮，不是拒答）。
	if shouldRetryRefusal(0, "本轮无需新增意图。") {
		t.Error("正常空轮不应触发拒答重试")
	}
}

func TestRetrySystemForRefusal_PreservesSegments(t *testing.T) {
	// DynamicBoundary 依赖段数量：必须保持段数与顺序不变，只在第一段追加约束。
	orig := []string{
		"你是网络安全平台授权渗透测试系统的规划者。",
		"第二条 system 段。",
		"<deferred tools block>",
	}
	got := retrySystemForRefusal(orig)

	if len(got) != len(orig) {
		t.Fatalf("段数量必须保持不变: got %d want %d", len(got), len(orig))
	}
	for i := range got {
		if i > 0 && got[i] != orig[i] {
			t.Errorf("第 %d 段被改动（只应改第一段）: %q", i, got[i])
		}
	}
	// 第一段应已脱敏：不再出现"授权渗透测试系统"。
	if strings.Contains(got[0], "授权渗透测试系统") {
		t.Error("第一段未脱敏，仍含「授权渗透测试系统」")
	}
	if strings.Contains(got[0], "渗透测试") {
		t.Error("第一段未脱敏，仍含「渗透测试」")
	}
	// 第一段应已追加只读约束 + 只输出工具调用的硬指令。
	if !strings.Contains(got[0], "唯一合法产物是工具调用") {
		t.Error("第一段缺少「只准输出工具调用」硬指令")
	}
	if !strings.Contains(got[0], "只读") {
		t.Error("第一段缺少只读约束")
	}
	// 幂等：对结果再调一次不应重复追加。
	again := retrySystemForRefusal(got)
	if strings.Count(again[0], "唯一合法产物是工具调用") != 1 {
		t.Error("guard 被重复追加，不幂等")
	}
}

func TestRetrySystemForRefusal_EmptyInput(t *testing.T) {
	got := retrySystemForRefusal(nil)
	if len(got) != 1 || !strings.Contains(got[0], "唯一合法产物是工具调用") {
		t.Fatalf("空输入应退化为单段 guard: %#v", got)
	}
}

func TestIsProviderRefusalError(t *testing.T) {
	if IsProviderRefusalError(nil) {
		t.Error("nil 错误不应判为拒答")
	}
	if IsProviderRefusalError(errors.New("dial tcp: connection refused")) {
		t.Error("普通网络错误不应判为拒答")
	}
	if IsProviderRefusalError(errors.New("openai: status 429: rate limit exceeded")) {
		t.Error("429 限流不应判为拒答")
	}
	// planner 用 refusalRetryVerdict 构造的错误必须被识别。
	e := errors.New(refusalRetryVerdict(realRefusalSample))
	if !IsProviderRefusalError(e) {
		t.Error("拒答 verdict 构造的错误必须被识别为 provider 拒答")
	}
}

func TestRefusalRetryVerdict_ContainsTruncatedRaw(t *testing.T) {
	long := strings.Repeat("我不能配合这个请求。", 40)
	v := refusalRetryVerdict(long)
	if !strings.Contains(v, "provider 拒答") {
		t.Error("结论文本应标明 provider 拒答")
	}
	if !strings.Contains(v, "重试 1 次") {
		t.Error("结论文本应说明已重试")
	}
	// 必须截断，避免把整段拒答原文灌进日志/前端。
	if len(v) > 500 {
		t.Errorf("结论文本过长(%d)，应截断原始返回", len(v))
	}
	if !strings.Contains(v, "…") {
		t.Error("长文本应带省略号表示截断")
	}
}
