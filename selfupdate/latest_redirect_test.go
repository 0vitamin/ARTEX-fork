package selfupdate

import (
	"context"
	"os"
	"runtime"
	"testing"
)

// TestFetchLatestViaRedirect 验证 API 限流时的降级通道：读 github.com 的 302
// 拿 tag，并按命名规则拼出资产地址。
//
// 会打真实网络，所以默认跳过；用 ARTEX_LIVE_UPDATE_TEST=1 打开。
func TestFetchLatestViaRedirect(t *testing.T) {
	if os.Getenv("ARTEX_LIVE_UPDATE_TEST") == "" {
		t.Skip("设 ARTEX_LIVE_UPDATE_TEST=1 才跑实网测试")
	}

	rel, err := fetchLatestViaRedirect(context.Background(), NewClient(""))
	if err != nil {
		t.Fatalf("降级通道失败: %v", err)
	}
	if rel.TagName == "" {
		t.Fatal("tag 为空")
	}
	t.Logf("tag = %s, html = %s", rel.TagName, rel.HTMLURL)

	name := AssetName(rel.TagName, runtime.GOOS, runtime.GOARCH)
	a, ok := rel.FindAsset(name)
	if !ok {
		t.Fatalf("降级通道没造出资产 %s，现有: %+v", name, rel.Assets)
	}
	t.Logf("zip  = %s", a.URL)
	if _, ok := rel.FindAsset(sumsAsset); !ok {
		t.Fatal("降级通道没造出 SHA256SUMS")
	}
}
