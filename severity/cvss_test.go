package severity

import "testing"

// 这些分数取自 NVD / 厂商安全公告里公开的向量与基础分，用来钉死公式实现。
func TestBaseScore_KnownVectors(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
		level  Level
	}{
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, LevelCritical},
		{"AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6, LevelCritical},
		{"AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8, LevelHigh},
		{"AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5, LevelHigh},
		// CORS 类：读到敏感数据但只读、作用域不变 → 中危
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", 6.5, LevelMedium},
		// CORS 类：只有响应头回显，拿不到数据 → 中危下限
		{"AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", 4.3, LevelMedium},
		// CORS 类：读到数据 + 作用域改变 → 高危
		{"AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N", 7.4, LevelHigh},
	}
	for _, c := range cases {
		v, err := ParseVector(c.vector)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", c.vector, err)
		}
		score, level, err := v.Score()
		if err != nil {
			t.Fatalf("%s 计算失败: %v", c.vector, err)
		}
		if score != c.want {
			t.Errorf("%s 期望 %.1f，得到 %.1f", c.vector, c.want, score)
		}
		if level != c.level {
			t.Errorf("%s 期望等级 %s，得到 %s", c.vector, c.level, level)
		}
	}
}

func TestParseVector_Errors(t *testing.T) {
	for _, bad := range []string{"", "AV:X/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "AV:N/AC:L"} {
		if _, err := ParseVector(bad); err == nil {
			t.Errorf("%q 应当报错", bad)
		}
	}
}

func TestLevelDowngrade(t *testing.T) {
	if LevelHigh.Downgrade() != LevelMedium || LevelCritical.Downgrade() != LevelHigh {
		t.Fatal("降级路径错误")
	}
	if LevelLow.Downgrade() != LevelLow {
		t.Fatal("低危不能无限降")
	}
}
