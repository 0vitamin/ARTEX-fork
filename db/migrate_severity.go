package db

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/severity"
)

// RecomputeLegacySeverity 给老库中「还没有系统定级」的漏洞补算一次等级。
//
// 判据是 original_severity 为空：新写入的记录一定会填这个字段，所以它是天然的一次性
// 哨兵。已经算过的、或人工改过 original_severity 的记录一律不动，重复启动无副作用。
// 只回填等级相关字段，不碰 summary/evidence/report/status。
func (d *DB) RecomputeLegacySeverity(ctx context.Context) (int, error) {
	rows, err := d.QueryContext(ctx,
		`SELECT id, vulnclass, name, summary, evidence, severity FROM findings WHERE original_severity = ''`)
	if err != nil {
		return 0, err
	}
	type legacy struct {
		id                     int64
		vulnclass, name, sum   string
		evidence, curSeverity  string
	}
	var items []legacy
	for rows.Next() {
		var it legacy
		if err := rows.Scan(&it.id, &it.vulnclass, &it.name, &it.sum, &it.evidence, &it.curSeverity); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(items) == 0 {
		return 0, nil
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	n := 0
	for _, it := range items {
		inf := severity.Infer(it.vulnclass, it.name, it.evidence+"\n"+it.sum, it.curSeverity)
		sev := string(inf.Level)
		if sev == "" || sev == "none" {
			sev = "low"
		}
		missing, _ := json.Marshal(inf.Missing)
		if inf.Missing == nil {
			missing = []byte("[]")
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET original_severity=$1, severity=$2, severity_reason=$3,
			 cvss_score=$4, cvss_vector=$5, severity_missing=$6 WHERE id=$7`,
			it.curSeverity, sev, strings.Join(inf.Reasons, "；"),
			inf.Score, inf.Vector.String(), string(missing), it.id); err != nil {
			return n, err
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
