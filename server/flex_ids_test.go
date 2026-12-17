package server

import (
	"encoding/json"
	"testing"
)

// TestFlexInt64s 覆盖前端把 finding id 当字符串传的兼容路径。
// 原始症状：组合拳提交报
// bad json: json: cannot unmarshal string into .finding_ids.0 of type int64
func TestFlexInt64s(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"纯数字", `[1,2]`, `[1,2]`},
		{"纯字符串", `["1","2"]`, `[1,2]`},
		{"混用并去重", `["3",3,4,"4",5]`, `[3,4,5]`},
		{"空数组", `[]`, `[]`},
		{"null", `null`, `null`},
		{"含空白", `[ "7" , 8 ]`, `[7,8]`},
	}
	for _, c := range cases {
		var got flexInt64s
		if err := json.Unmarshal([]byte(c.in), &got); err != nil {
			t.Fatalf("%s: 解析失败: %v", c.name, err)
		}
		b, err := json.Marshal([]int64(got))
		if err != nil {
			t.Fatalf("%s: 序列化失败: %v", c.name, err)
		}
		if string(b) != c.want {
			t.Fatalf("%s: 得到 %s，期望 %s", c.name, b, c.want)
		}
	}

	for _, bad := range []string{`["abc"]`, `[{"x":1}]`, `"12"`} {
		var got flexInt64s
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Fatalf("非法输入 %s 应当报错，却解析成 %v", bad, []int64(got))
		}
	}
}
