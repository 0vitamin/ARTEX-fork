package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCompactIntentsAnnotatesCombo(t *testing.T) {
	comboPayload, _ := json.Marshal(map[string]any{
		"summary":                 "组合拳：SQLi 注入 + 未授权导出",
		"combo":                   true,
		"source_finding_ids":      []int64{11, 12},
		"source_finding_node_ids": []int64{21, 22},
		"asset_ids":               []int64{7},
	})
	plainPayload, _ := json.Marshal(map[string]any{"summary": "普通深挖", "asset_ids": []int64{7}})

	nodes := []*db.Node{
		{ID: 100, Payload: comboPayload, State: "open"},
		{ID: 101, Payload: plainPayload, State: "open"},
	}
	out := compactIntents(nodes, nil, nil)
	if len(out) != 2 {
		t.Fatalf("want 2 intents, got %d", len(out))
	}

	combo := out[0]
	if v, _ := combo["combo"].(bool); !v {
		t.Fatalf("combo intent missing combo=true: %+v", combo)
	}
	if ids, ok := combo["source_finding_ids"].([]any); !ok || len(ids) != 2 || ids[0] != float64(11) {
		t.Fatalf("combo source_finding_ids: %+v", combo["source_finding_ids"])
	}
	if ids, ok := combo["source_finding_node_ids"].([]any); !ok || len(ids) != 2 {
		t.Fatalf("combo source_finding_node_ids: %+v", combo["source_finding_node_ids"])
	}

	plain := out[1]
	if _, ok := plain["combo"]; ok {
		t.Fatalf("plain intent must not carry combo: %+v", plain)
	}
	if _, ok := plain["source_finding_ids"]; ok {
		t.Fatalf("plain intent must not carry source_finding_ids: %+v", plain)
	}
}
