package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DBFinding is a row in the standalone findings table. It persists across task
// deletion unless the caller explicitly requests related finding cleanup.
type DBFinding struct {
	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding // populated only for export

	ID        int64
	TaskID    *int64
	NodeID    *int64
	VulnClass string
	Name      string // 漏洞名称(可读标题);为空时前端回退展示 VulnClass
	Severity  string
	Summary   string
	Evidence  string
	Worker    string
	AssetIDs  []int64
	Status    string
	Report    string // 详细报告(Markdown);仅 GetFinding 填充,列表查询不带
	// 前置评判(Agent)置信评估：与 Severity/Status 正交，原始等级永不被覆盖。
	ConfidenceScore  float64
	ConfidenceLabel  string
	ConfidenceNote   string
	ConfidenceJudged bool // 是否已被 validator 真正写回过(幂等哨兵)；false = 尚未评判
	// 系统定级：Severity 存按 CVSS 3.1 从证据算出的等级，OriginalSeverity 存 worker 上报的原值。
	// SeverityMissing 是「想升级还缺哪些证据」，页面直接展示，不做二次推断。
	OriginalSeverity string
	SeverityReason   string
	CVSSScore        float64
	CVSSVector       string
	SeverityMissing  []string
	// 同型归并：DedupKey 是代码算的指纹，CanonicalID 指向主条目（非空的都是重复条目）。
	DedupKey    string
	CanonicalID *int64
	NeedsChain  bool
	// 报告撰写生命周期状态(独立于 Status)：none/writing/paused/done。
	ReportState      string
	ReportStartedAt  *time.Time
	ReportSessionKey string
	CreatedAt        time.Time
	TaskDescription  string // populated via LEFT JOIN on tasks
}

// Finding triage states (findings.status).
const (
	FindingPending       = "pending"        // 待处理
	FindingInProgress    = "in_progress"    // 处理中
	FindingConfirmed     = "confirmed"      // 已确认(真实漏洞,未修复)
	FindingResolved      = "resolved"       // 已处理
	FindingFixed         = "fixed"          // 已修复
	FindingFalsePositive = "false_positive" // 误报
	FindingIgnored       = "ignored"        // 忽略
	FindingDuplicate     = "duplicate"      // 重复
	FindingRiskAccepted  = "risk_accepted"  // 风险接受
)

// Finding report writing states (findings.report_state). 独立于 triage status，
// 只跟踪 reporter 写报告这一步的生命周期。
const (
	ReportNone    = "none"    // 未开始
	ReportWriting = "writing" // 撰写中(reporter 已触发)
	ReportPaused  = "paused"  // 超时暂停(看门狗置,等待手动恢复)
	ReportDone    = "done"    // 已完成
)

// ValidReportState reports whether s is a known report lifecycle state.
func ValidReportState(s string) bool {
	switch s {
	case ReportNone, ReportWriting, ReportPaused, ReportDone:
		return true
	}
	return false
}

// ValidFindingStatus reports whether s is a known triage state.
func ValidFindingStatus(s string) bool {
	switch s {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

// IsTerminalFindingStatus 表示漏洞已结案：agent 不再对它做跟进/复测/评判。
// 含三类正面结案(confirmed/resolved/fixed)与四类人工否定裁决
// (false_positive/ignored/duplicate/risk_accepted)——后者虽作为深挖线索，
// 但作为"这个漏洞"已经结案，只是线索沿血缘传到别处继续挖。
func IsTerminalFindingStatus(s string) bool {
	switch s {
	case FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

// FindingStatusWeight 把人工否定裁决映射为深挖线索权重（越大越优先）。
// 只由人工裁决状态驱动——AI 置信不进权重，避免 LLM 猜测主导深挖优先级。
// 非否定状态返回 0（不产生线索）。
func FindingStatusWeight(s string) int {
	switch s {
	case FindingFalsePositive:
		return 1
	case FindingDuplicate:
		return 2
	case FindingIgnored:
		return 3
	case FindingRiskAccepted:
		return 4
	}
	return 0
}

// IsAgentSkipStatus 表示 agent 不该再对该漏洞做跟进操作：
//   - in_progress：用户/复测正在处理中，避开去找别的漏洞
//   - confirmed/resolved/fixed：已结案，不再在原漏洞上操作
//
// 注意：4 种否定裁决(false_positive/duplicate/ignored/risk_accepted)【不】在此列——
// 用户要求这些作为深挖线索继续挖，它们沿血缘传播(见 M4 weight_leads)，
// 所以保留在 finding_list 里，只是 triage_status 标注清楚让 planner 按线索处理。
func IsAgentSkipStatus(s string) bool {
	switch s {
	case FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed:
		return true
	}
	return false
}

// IsNegativeFindingStatus 表示人工否定裁决状态（深挖线索来源）。
func IsNegativeFindingStatus(s string) bool { return FindingStatusWeight(s) > 0 }

// Confidence labels written by the validator agent. score 0~1, label is one of these.
const (
	ConfidenceSufficient   = "sufficient"   // 证据充分·通过 (score 1.0)
	ConfidenceQuestionable = "questionable" // 存疑·待复核 (score 0.4~0.7)
	ConfidenceLow          = "low"          // 低置信·强烈复核 (score 0.1~0.3)
	ConfidenceLikelyFalse  = "likely_false" // 疑似误报 (score 0.0)
)

// ValidConfidenceLabel reports whether s is a known confidence label.
func ValidConfidenceLabel(s string) bool {
	switch s {
	case ConfidenceSufficient, ConfidenceQuestionable, ConfidenceLow, ConfidenceLikelyFalse:
		return true
	}
	return false
}

// Finding severity levels (findings.severity).
const (
	SeverityCritical = "critical" // 严重
	SeverityHigh     = "high"     // 高
	SeverityMedium   = "medium"   // 中
	SeverityLow      = "low"      // 低
)

// ValidSeverity reports whether s is a known severity level.
func ValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

// AddFinding inserts a finding into the standalone findings table. taskID and
// nodeID may be 0 (stored as NULL). name may be "" (frontend falls back to
// vulnclass). Returns the new finding id.
func (d *DB) AddFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	aidsJSON, _ := json.Marshal(assetIDs)
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	var tid, nid *int64
	if taskID > 0 {
		tid = &taskID
	}
	if nodeID > 0 {
		nid = &nodeID
	}
	var id int64
	err := d.QueryRow(
		`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		tid, nid, vulnclass, name, severity, summary, evidence, worker, string(aidsJSON),
	).Scan(&id)
	return id, err
}

// findingSelectCols is the column list (with task_description join) every finding
// list query selects, so scanFinding stays in sync across callers.
const findingSelectCols = `f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
	       f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), f.created_at,
	       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
	       COALESCE(f.confidence_score, 1.0), COALESCE(f.confidence_label, 'sufficient'), COALESCE(f.confidence_note, ''), COALESCE(f.confidence_judged, false),
	       COALESCE(f.report_state, 'none'), f.report_started_at, COALESCE(f.report_session_key, ''),
 (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id),
	       COALESCE(f.original_severity, ''), COALESCE(f.severity_reason, ''), COALESCE(f.cvss_score, 0),
	       COALESCE(f.cvss_vector, ''), COALESCE(f.severity_missing::text, '[]'),
	       COALESCE(f.dedup_key, ''), f.canonical_id, COALESCE(f.needs_chain, false)`

// scanFindingRow materializes one row selected via findingSelectCols.
// withReport=true 时额外读末尾的 COALESCE(f.report,'')。
// 所有查询必须走这里——之前三处手写 Scan 各自维护列顺序，加列时漏改一处就
// 会让整个详情页/导出报 "expected N destination arguments"，前端只显示"未找到"。
func scanFindingRow(sc interface{ Scan(...any) error }, withReport bool) (*DBFinding, error) {
	f := &DBFinding{}
	var aidsJSON, missingJSON string
	dest := []any{
		&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt,
		&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion,
		&f.ConfidenceScore, &f.ConfidenceLabel, &f.ConfidenceNote, &f.ConfidenceJudged,
		&f.ReportState, &f.ReportStartedAt, &f.ReportSessionKey, &f.TrafficCount,
		&f.OriginalSeverity, &f.SeverityReason, &f.CVSSScore, &f.CVSSVector, &missingJSON,
		&f.DedupKey, &f.CanonicalID, &f.NeedsChain,
	}
	if withReport {
		dest = append(dest, &f.Report)
	}
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
	_ = json.Unmarshal([]byte(missingJSON), &f.SeverityMissing)
	return f, nil
}

// scanFindings materializes rows selected via findingSelectCols.
func scanFindings(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]*DBFinding, error) {
	var out []*DBFinding
	for rows.Next() {
		f, err := scanFindingRow(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListFindings returns all findings (newest first), joined with task description.
// Kept for the dashboard's summary; the paginated 发现 page uses ListFindingsPage.
func (d *DB) ListFindings(limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
		SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		ORDER BY f.created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// FindingFilter narrows a paginated findings query. Empty-string fields mean "no
// filter on that column". Sort is "severity" (severity desc, then newest) or
// anything else (newest first).
type FindingFilter struct {
	Severity  string // high | medium | low
	Status    string // pending | false_positive | ignored | resolved
	VulnClass string
	TaskID    string // 任务 id(字符串形式;空/非法 = 不按任务筛选)
	Query     string // 名称/类型/摘要/证据/报告正文的模糊检索关键词
	Sort      string // "severity" | "time"
	// AssetScope 是资产树的节点 key(a:<id> / c:<id> / r:<domain> / __none__),
	// 选中一个节点等于选中它的整棵子树。空 = 不按资产筛选。
	AssetScope string

	// 下面三个由 applyAssetScope 从 AssetScope 解析而来,调用方不用设置。
	assetIDs  []int64 // 子树里所有资产 id
	assetNone bool    // 只要「未关联资产」的发现
	assetMiss bool    // 选中的节点在当前筛选下不存在 → 结果恒空
}

// FindingUnassignedTask is the task filter sentinel for findings whose task is
// absent. That includes rows created without a task and rows retained after their
// originating task was deleted (the findings FK is ON DELETE SET NULL).
const FindingUnassignedTask = "__unassigned__"

// where builds the WHERE clause (shared by the page and count queries) plus its
// positional args. All values are parameterized; Query also escapes ILIKE
// wildcards so user input is always matched literally.
func (f FindingFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("f.%s = $%d", col, len(args)))
	}
	add("severity", f.Severity)
	add("status", f.Status)
	add("vulnclass", f.VulnClass)
	// task_id 是 bigint 列,按整数比较(不能走上面的文本 add);空/非法值忽略。
	if f.TaskID == FindingUnassignedTask {
		conds = append(conds, "(f.task_id IS NULL OR t.id IS NULL)")
	} else if tid, err := strconv.ParseInt(f.TaskID, 10, 64); err == nil && tid > 0 {
		args = append(args, tid)
		conds = append(conds, fmt.Sprintf("f.task_id = $%d", len(args)))
	}
	// 资产筛选:asset_ids 是 jsonb 数组,@> ANY(...) 能走 idx_findings_asset_ids。
	switch {
	case f.assetMiss:
		conds = append(conds, "FALSE")
	case f.assetNone:
		// 「未关联资产」= asset_ids 为空,或者里面的 id 一个都不在 assets 表里
		// (资产已被删除)。两类都进资产树的未关联桶,这里必须同样收下,否则桶上
		// 的计数会大于点开后能查到的条数。
		conds = append(conds, `(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)`)
	case len(f.assetIDs) > 0:
		args = append(args, assetIDContainments(f.assetIDs))
		conds = append(conds, fmt.Sprintf("f.asset_ids @> ANY($%d::jsonb[])", len(args)))
	}
	if query := strings.TrimSpace(f.Query); query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		args = append(args, "%"+escaped+"%")
		placeholder := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(
			COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR
			f.vulnclass ILIKE %s ESCAPE '\' OR
			f.summary ILIKE %s ESCAPE '\' OR
			f.evidence ILIKE %s ESCAPE '\' OR
			COALESCE(f.report, '') ILIKE %s ESCAPE '\'
		)`, placeholder, placeholder, placeholder, placeholder, placeholder))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListFindingsPage returns one page of findings matching the filter, plus the
// total count of matching rows (for the frontend pager). page is 1-based.
func (d *DB) ListFindingsPage(f FindingFilter, page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, err
	}
	where, args := f.where()

	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// Avoid overflowing (page-1)*pageSize for an arbitrarily large page number.
	// Once the requested page is beyond the exact count, no data query is needed.
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}

	order := "f.created_at DESC, f.id DESC"
	if f.Sort == "severity" {
		// critical > high > medium > low > 其它, then newest first.
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	q := fmt.Sprintf(`
		SELECT %s
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d`, findingSelectCols, where, order, len(args)+1, len(args)+2)
	rows, err := d.Query(q, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanFindings(rows)
	return out, total, err
}

// FindingGroup is one task-level bucket in the global findings view. TaskID is
// nil for both findings that never had a task and findings retained after task
// deletion; those records intentionally share one "unassigned/deleted" bucket.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"` // 可选任务名称;空=未命名
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// ListFindingGroups returns a page of task groups matching the same filters as
// ListFindingsPage. The group count and finding count are independent totals so
// clients can page groups without losing the exact export/selection count.
func (d *DB) ListFindingGroups(f FindingFilter, page, pageSize int) ([]FindingGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args := f.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where +
		` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued`

	var groupTotal, findingTotal int
	countQuery := `SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (` +
		`SELECT COUNT(*) AS finding_count` + grouped + `) grouped_findings`
	if err := d.QueryRow(countQuery, args...).Scan(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}

	order := "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
	if f.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created_at) DESC, t.id DESC NULLS LAST`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	query := fmt.Sprintf(`SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE
			WHEN t.status IN ('done','failed','timeout') THEN t.status
			WHEN t.queued THEN 'queued'
			WHEN t.paused THEN 'paused'
			ELSE t.status
		END, ''),
		COUNT(*),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		MAX(f.created_at)%s
		ORDER BY %s LIMIT $%d OFFSET $%d`, grouped, order, len(args)+1, len(args)+2)
	rows, err := d.Query(query, pageArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	groups := []FindingGroup{}
	for rows.Next() {
		var group FindingGroup
		var taskID sql.NullInt64
		if err := rows.Scan(&taskID, &group.TaskName, &group.TaskDescription, &group.TaskStatus, &group.Count,
			&group.Critical, &group.High, &group.Medium, &group.Low, &group.LastFoundAt); err != nil {
			return nil, 0, 0, err
		}
		if taskID.Valid {
			id := taskID.Int64
			group.TaskID = &id
		}
		groups = append(groups, group)
	}
	return groups, groupTotal, findingTotal, rows.Err()
}

// ErrFindingOriginUnavailable means a retained finding no longer has a live
// owning task and finding node from which a follow-up intent can be derived.
var ErrFindingOriginUnavailable = errors.New("finding origin is no longer available")

// AddFindingFollowUpIntent atomically creates a priority-10 human intent from a
// live finding node, copies that finding's asset anchors, records the
// finding --derived_from--> intent lineage edge, and persists its audit activity.
// The returned activity is the committed row and can be broadcast as-is without
// calling AppendActivity again.
func (s *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, Activity{}, err
	}
	defer tx.Rollback()

	var liveNodeID int64
	err = tx.QueryRow(`SELECT n.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'
		FOR SHARE OF f, t, n`, findingID, findingNodeID, s.expID).Scan(&liveNodeID)
	if err == sql.ErrNoRows {
		return 0, Activity{}, ErrFindingOriginUnavailable
	}
	if err != nil {
		return 0, Activity{}, err
	}

	anchors := []int64{}
	anchorRows, err := tx.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, liveNodeID)
	if err != nil {
		return 0, Activity{}, err
	}
	for anchorRows.Next() {
		var assetID int64
		if err := anchorRows.Scan(&assetID); err != nil {
			anchorRows.Close()
			return 0, Activity{}, err
		}
		anchors = append(anchors, assetID)
	}
	if err := anchorRows.Err(); err != nil {
		anchorRows.Close()
		return 0, Activity{}, err
	}
	if err := anchorRows.Close(); err != nil {
		return 0, Activity{}, err
	}

	payload := map[string]any{
		"summary":                description,
		"source_finding_id":      findingID,
		"source_finding_node_id": liveNodeID,
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, Activity{}, err
	}
	var intentID int64
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, s.expID, raw).Scan(&intentID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
		SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
		ON CONFLICT DO NOTHING`, intentID, liveNodeID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		VALUES ($1,$2,$3,$4)`, s.expID, liveNodeID, RelDerivedFrom, intentID); err != nil {
		return 0, Activity{}, err
	}

	audit.NodeID = &intentID
	if summary := strings.TrimSpace(audit.Summary); summary != "" {
		audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
	} else {
		audit.Summary = ""
	}
	metadata := audit.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	if err := tx.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
RETURNING id, created_at`, s.expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
		utf8Clean(audit.Summary), utf8Clean(audit.Detail), metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
		Scan(&audit.ID, &audit.CreatedAt); err != nil {
		return 0, Activity{}, err
	}
	audit.Metadata = metadata
	if err := tx.Commit(); err != nil {
		return 0, Activity{}, err
	}
	return intentID, audit, nil
}

// FindingsByIDs returns findings with the given ids from the standalone
// findings table. Unknown ids are simply absent from the result.
func (d *DB) FindingsByIDs(ids []int64) ([]*DBFinding, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// AddComboFollowUpIntent atomically creates one priority-10 human intent from
// several finding nodes that all live in THIS exploration/task, copies the
// union of their asset anchors, records one finding --derived_from--> intent
// lineage edge per source finding, and persists one audit activity.
//
// Every finding must resolve to a live finding node inside this exploration.
// Any missing / foreign (other-task) node fails the whole transaction with
// ErrFindingOriginUnavailable — no asset leap across tasks is possible.
func (s *ExplorationStore) AddComboFollowUpIntent(findingIDs []int64, description string, audit Activity) (int64, Activity, error) {
	// de-dupe, preserve first-seen order (avoids duplicate-edge PK conflicts)
	seen := make(map[int64]bool, len(findingIDs))
	ids := make([]int64, 0, len(findingIDs))
	for _, id := range findingIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) < 2 {
		return 0, Activity{}, ErrFindingOriginUnavailable
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, Activity{}, err
	}
	defer tx.Rollback()

	// Resolve each finding to its live finding node in THIS exploration.
	rows, err := tx.Query(`SELECT f.id, n.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id = ANY($1::bigint[]) AND t.exploration_id=$2 AND n.kind='finding'
		FOR SHARE OF f, t, n`, ids, s.expID)
	if err != nil {
		return 0, Activity{}, err
	}
	nodeByFinding := make(map[int64]int64, len(ids))
	for rows.Next() {
		var fid, nid int64
		if err := rows.Scan(&fid, &nid); err != nil {
			rows.Close()
			return 0, Activity{}, err
		}
		nodeByFinding[fid] = nid
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, Activity{}, err
	}
	if err := rows.Close(); err != nil {
		return 0, Activity{}, err
	}
	if len(nodeByFinding) != len(ids) {
		return 0, Activity{}, ErrFindingOriginUnavailable
	}

	sourceFindingIDs := make([]int64, 0, len(ids))
	sourceNodeIDs := make([]int64, 0, len(ids))
	for _, fid := range ids {
		sourceFindingIDs = append(sourceFindingIDs, fid)
		sourceNodeIDs = append(sourceNodeIDs, nodeByFinding[fid])
	}

	// union of asset anchors across all source nodes
	anchorRows, err := tx.Query(`SELECT DISTINCT asset_id FROM exploration_anchors
		WHERE node_id = ANY($1::bigint[]) ORDER BY asset_id`, sourceNodeIDs)
	if err != nil {
		return 0, Activity{}, err
	}
	anchors := []int64{}
	for anchorRows.Next() {
		var assetID int64
		if err := anchorRows.Scan(&assetID); err != nil {
			anchorRows.Close()
			return 0, Activity{}, err
		}
		anchors = append(anchors, assetID)
	}
	if err := anchorRows.Err(); err != nil {
		anchorRows.Close()
		return 0, Activity{}, err
	}
	if err := anchorRows.Close(); err != nil {
		return 0, Activity{}, err
	}

	payload := map[string]any{
		"summary":                 description,
		"combo":                   true,
		"source_finding_ids":      sourceFindingIDs,
		"source_finding_node_ids": sourceNodeIDs,
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, Activity{}, err
	}
	var intentID int64
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, s.expID, raw).Scan(&intentID); err != nil {
		return 0, Activity{}, err
	}
	for _, assetID := range anchors {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
			VALUES ($1,$2) ON CONFLICT DO NOTHING`, intentID, assetID); err != nil {
			return 0, Activity{}, err
		}
	}
	for _, nodeID := range sourceNodeIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
			VALUES ($1,$2,$3,$4)`, s.expID, nodeID, RelDerivedFrom, intentID); err != nil {
			return 0, Activity{}, err
		}
	}

	audit.NodeID = &intentID
	if summary := strings.TrimSpace(audit.Summary); summary != "" {
		audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
	} else {
		audit.Summary = ""
	}
	metadata := audit.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	if err := tx.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
RETURNING id, created_at`, s.expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
		utf8Clean(audit.Summary), utf8Clean(audit.Detail), metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
		Scan(&audit.ID, &audit.CreatedAt); err != nil {
		return 0, Activity{}, err
	}
	audit.Metadata = metadata
	if err := tx.Commit(); err != nil {
		return 0, Activity{}, err
	}
	return intentID, audit, nil
}

// ListFindingsForExport returns findings for the 发现 page 导出功能，携带完整
// report 字段、不分页。ids 非空时按这批 finding id 精确导出(勾选导出),忽略
// filter;ids 为空时按 filter 导出(导出当前筛选/全部)。结果按严重等级降序、
// 再按时间倒序,与「导出汇总报告」的分组顺序一致。
func (d *DB) ListFindingsForExport(f FindingFilter, ids []int64) ([]*DBFinding, error) {
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, '')`

	var q string
	var args []any
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		for i, id := range ids {
			ph[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id
			WHERE f.id IN (` + strings.Join(ph, ",") + `)
			` + order
	} else {
		scoped, err := d.applyAssetScope(f)
		if err != nil {
			return nil, err
		}
		where, wargs := scoped.where()
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id` + where + `
			` + order
		args = wargs
	}

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*DBFinding
	for rows.Next() {
		f, err := scanFindingRow(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FindingStats is the whole-table aggregate powering the 发现 page's stat cards
// and vuln-class filter — computed server-side so it stays exact regardless of
// pagination.
type FindingStats struct {
	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Critical    int                 `json:"critical"`
	High        int                 `json:"high"`
	Medium      int                 `json:"medium"`
	Low         int                 `json:"low"`
	VulnClasses []string            `json:"vulnclasses"`
	Tasks       []FindingTaskOption `json:"tasks"` // 有漏洞的任务(供「按任务」下拉)
}

// FindingTaskOption is one entry in the 发现 page's 任务 filter: a task that has at
// least one finding, with its description and finding count. Description is empty when
// the task has since been deleted (finding rows persist), so the frontend falls back to
// the id.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"` // 可选任务名称;空=未命名
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// FindingStats returns whole-table counts (by severity + pending) and the sorted
// set of distinct vuln classes.
func (d *DB) FindingStats() (*FindingStats, error) {
	st := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}
	err := d.QueryRow(`SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE status = 'pending'),
		COUNT(*) FILTER (WHERE severity = 'critical'),
		COUNT(*) FILTER (WHERE severity = 'high'),
		COUNT(*) FILTER (WHERE severity = 'medium'),
		COUNT(*) FILTER (WHERE severity = 'low')
		FROM findings`).Scan(&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low)
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vc string
		if err := rows.Scan(&vc); err != nil {
			return nil, err
		}
		st.VulnClasses = append(st.VulnClasses, vc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// 任务下拉:有漏洞的任务,带描述(任务删除后为空,前端回退 id)和条数,最新有漏洞的排前。
	trows, err := d.Query(`SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id IS NOT NULL
		GROUP BY f.task_id, t.name, t.description
		ORDER BY MAX(f.created_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer trows.Close()
	for trows.Next() {
		var opt FindingTaskOption
		if err := trows.Scan(&opt.ID, &opt.Name, &opt.Description, &opt.Count); err != nil {
			return nil, err
		}
		st.Tasks = append(st.Tasks, opt)
	}
	if err := trows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	vulnclasses := make(map[string]bool, len(st.VulnClasses))
	for _, vulnclass := range st.VulnClasses {
		vulnclasses[vulnclass] = true
	}
	for _, aggregate := range archived {
		cold := aggregate.FindingStats
		st.Total += cold.Total
		st.Pending += cold.Pending
		st.Critical += cold.Critical
		st.High += cold.High
		st.Medium += cold.Medium
		st.Low += cold.Low
		for _, vulnclass := range cold.VulnClasses {
			if vulnclass != "" {
				vulnclasses[vulnclass] = true
			}
		}
	}
	st.VulnClasses = st.VulnClasses[:0]
	for vulnclass := range vulnclasses {
		st.VulnClasses = append(st.VulnClasses, vulnclass)
	}
	sort.Strings(st.VulnClasses)
	return st, nil
}

// GetFinding returns a single finding row (with task_description joined and the
// full Markdown report), or nil when no row has that id. Unlike the list queries
// it also selects `report` — that column is only needed on the detail page.
func (d *DB) GetFinding(id int64) (*DBFinding, error) {
	row := d.QueryRow(`SELECT `+findingSelectCols+`, COALESCE(f.report, '')
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = $1`, id)
	f, err := scanFindingRow(row, true)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

// DeleteFinding removes a finding entirely: the standalone findings row and its
// originating exploration node (kind='finding'), so it disappears from the findings
// list, the per-task 发现 Tab, and the exploration graph alike. Deleting the node
// cascades its edges + node_assets and nulls any activity referencing it. Returns
// rows affected (0 = no finding with that id).
func (d *DB) DeleteFinding(id int64) (n int64, err error) {
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				return nil
			}
			return err
		}
		var nodeID sql.NullInt64
		if err := tx.QueryRow(`DELETE FROM findings WHERE id=$1 RETURNING node_id`, id).Scan(&nodeID); err != nil {
			return err
		}
		if nodeID.Valid {
			if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, nodeID.Int64); err != nil {
				return err
			}
		}
		n = 1
		return nil
	})
	return
}

// DeleteFindingsByTask removes all findings rows of a task. The originating
// exploration finding nodes are cascade-deleted separately when the task's
// exploration subgraph is dropped. Returns rows deleted.
func (d *DB) DeleteFindingsByTask(taskID int64) (int64, error) {
	res, err := d.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetFindingStatus updates one finding's triage state. Returns rows affected.
//
// 底层 setter：只改状态、不登记推送事件。生产代码改状态请走
// SetFindingStatusWithNotify —— 直接调本函数会让「状态变更推送」静默失效。
// 保留它是为了让不关心通知的用例（参数校验、复测流程）能单独驱动状态。
func (d *DB) SetFindingStatus(id int64, status string) (int64, error) {
	res, err := d.Exec(`UPDATE findings SET status=$1 WHERE id=$2`, status, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RecordFindingConfidenceError 表示前置评判的置信写回违反约束（分数越界/标签非法/重复写回）。
var RecordFindingConfidenceError = errors.New("invalid finding confidence")

// FindingConfidence 是前置评判 Agent 对某漏洞的证据充分度评估。
type FindingConfidence struct {
	Score float64
	Label string
	Note  string
}

// RecordFindingConfidenceTx 在调用方事务内写回漏洞的前置评判置信评估。
// 语义：
//   - severity（原始等级）、status（处置状态）都不由本函数改；status 的推进由调用方
//     显式通过 SetFindingStatusTx 完成，保持"字段作者分明"。
//   - 幂等：confidence_judged 已为 true 时拒绝覆盖（一次评判只写一次），
//     返回 (false, nil) 让调用方识别为重复写回而非错误。**不能用 confidence_label
//     判断**：该列默认值就是 'sufficient'，"非空" 恒成立，会把第一次写回误判成
//     已评判，导致 validator 空转、reporter 永不触发。
//   - score 必须在 [0,1]，label 必须是四档之一。
func RecordFindingConfidenceTx(ctx context.Context, tx *sql.Tx, id int64, score float64, label, note string) (bool, error) {
	if score < 0 || score > 1 || !ValidConfidenceLabel(label) {
		return false, RecordFindingConfidenceError
	}
	var curJudged bool
	var curStatus string
	if err := tx.QueryRowContext(ctx, `SELECT confidence_judged, COALESCE(status,'pending') FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&curJudged, &curStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	// 代码层门禁：已结案/已裁决的漏洞不再接受评判写回。
	// 避免 validator 在用户裁决后又把置信改掉——裁决优先于 AI 评估。
	if IsTerminalFindingStatus(curStatus) {
		return false, nil
	}
	// 幂等：judged 哨兵由本函数唯一置位，重复写回一律跳过。
	if curJudged {
		return false, nil // 已评判过，幂等跳过
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET confidence_score=$2, confidence_label=$3, confidence_note=$4, confidence_judged=true WHERE id=$1`,
		id, score, label, note); err != nil {
		return false, err
	}
	return true, nil
}

// FindingNodeInfo 由独立 finding id 反查探索节点 id 与任务 id。
// record_finding_verdict 的触发上下文只带独立 id，reporter 需要 node_id 才能写报告。
func (d *DB) FindingNodeInfo(id int64) (nodeID, taskID int64, err error) {
	err = d.QueryRow(`SELECT node_id, task_id FROM findings WHERE id=$1`, id).Scan(&nodeID, &taskID)
	return
}

// RecordFindingVerdict 是前置评判写回的完整事务：写置信评估 + 按结论推进处置状态。
// 状态推进规则（原 severity 永不被改）：
//   - sufficient(score 1.0)：证据充分 → confirmed（已确认）
//   - questionable/low/likely_false：保持 pending，只在报告/UI 标注，等人工裁决
//
// 误报的最终裁决(false_positive)永远留给用户，评判 Agent 只能给 low/likely_false 建议。
// 幂等：已评判过的 finding 返回 (false, nil)，不重复推进状态。
func (d *DB) RecordFindingVerdict(ctx context.Context, id int64, score float64, label, note string) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	written, err := RecordFindingConfidenceTx(ctx, tx, id, score, label, note)
	if err != nil || !written {
		return written, err
	}
	if label == ConfidenceSufficient {
		if _, _, _, _, err := SetFindingStatusTx(ctx, tx, id, FindingConfirmed); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// SetFindingReportByNodeID sets the Markdown report on the standalone finding row
// whose node_id matches — report_finding returns that node id, so an agent tool
// can address the finding it just created. Returns rows affected (0 when no row).
func (d *DB) SetFindingReportByNodeID(nodeID int64, report string) (int64, error) {
	return d.SetFindingReportVersionByNodeID(context.Background(), nodeID, report, nil)
}

// setFindingCol updates one text column on the standalone finding row AND mirrors
// the new value into the originating exploration node's payload under jsonKey, so the
// per-task 发现 Tab (which reads the node payload, not this table) stays in sync.
// Returns rows affected (0 when no finding has that id); the node sync is best-effort.
// col and jsonKey MUST be trusted constants (they are interpolated into SQL) — never
// pass user input.
func (d *DB) setFindingCol(id int64, col, jsonKey, val string) (int64, error) {
	var nodeID *int64
	err := d.QueryRow(`UPDATE findings SET `+col+`=$1 WHERE id=$2 RETURNING node_id`, val, id).Scan(&nodeID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		_, _ = d.Exec(`UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{`+jsonKey+`}', to_jsonb($1::text))
			WHERE id = $2`, val, *nodeID)
	}
	return 1, nil
}

// SetFindingSeverity updates one finding's severity (+ node payload sync). Returns
// rows affected (0 when no finding has that id).
func (d *DB) SetFindingSeverity(id int64, severity string) (int64, error) {
	return d.setFindingCol(id, "severity", "severity", severity)
}

// SetFindingSeverityFull 一次写完定级相关的全部字段：等级、CVSS 分数与向量、
// 缺项清单、判定依据，并同步 node payload 的 severity。
//
// 为什么必须一起改：validator 交叉校验判定「实际影响未验证」时，光把 severity 降下来
// 而把旧的 cvss_score / cvss_vector 留在库里，页面就会出现「等级=中危、分数=7.5」这种
// 自打脸的组合，比不降还糟。宁可整组一起写，也不留半截。
func (d *DB) SetFindingSeverityFull(id int64, severity string, score float64, vector, reason string, missing []string) (int64, error) {
	missJSON, _ := json.Marshal(missing)
	if missing == nil {
		missJSON = []byte("[]")
	}
	var nodeID *int64
	err := d.QueryRow(`UPDATE findings SET severity=$1, cvss_score=$2, cvss_vector=$3,
		severity_reason=$4, severity_missing=$5 WHERE id=$6 RETURNING node_id`,
		severity, score, vector, reason, string(missJSON), id).Scan(&nodeID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		_, _ = d.Exec(`UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{severity}', to_jsonb($1::text))
			WHERE id = $2`, severity, *nodeID)
	}
	return 1, nil
}

// SetFindingName updates one finding's 漏洞名称 (+ node payload sync). Empty name is
// allowed — the frontend falls back to the vuln class for display.
func (d *DB) SetFindingName(id int64, name string) (int64, error) {
	return d.setFindingCol(id, "name", "name", name)
}

// SetFindingVulnClass updates one finding's 漏洞类别 (+ node payload sync).
func (d *DB) SetFindingVulnClass(id int64, vulnclass string) (int64, error) {
	return d.setFindingCol(id, "vulnclass", "vulnclass", vulnclass)
}

// FindingMeta is the standalone-row data (id, triage state, anchored assets) the
// per-task view grafts onto its exploration-node findings.
type FindingMeta struct {
	TrafficCount int

	ID       int64
	Status   string
	AssetIDs []int64
	// 前置评判置信（AI 产出，供 agent 提示与人工复核门禁消费；不参与权重）。
	ConfidenceScore float64
	ConfidenceLabel string
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata (status + anchored asset ids) via the asset store, so callers holding
// only an AssetStore (e.g. the agent ToolSet) can reach it without a raw *DB.
func (a *AssetStore) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	return a.db.FindingMetaByNodeID(taskID)
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata, so the per-task view (which reads exploration nodes) can show and
// edit the same status — and the same anchored assets — as the global 发现 page.
func (d *DB) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	out := map[int64]FindingMeta{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT node_id, id, COALESCE(status,'pending'), asset_ids,
		(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id),
		COALESCE(confidence_score,0), COALESCE(confidence_label,'')
		FROM findings WHERE task_id=$1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid int64
		var m FindingMeta
		var aidsJSON string
		if err := rows.Scan(&nid, &m.ID, &m.Status, &aidsJSON, &m.TrafficCount, &m.ConfidenceScore, &m.ConfidenceLabel); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &m.AssetIDs)
		out[nid] = m
	}
	return out, rows.Err()
}

// ---------- 报告撰写生命周期状态机 ----------
// 独立于 triage status，只跟踪 reporter 写报告这一步。所有写操作都用条件
// UPDATE（WHERE report_state IN (...)）保证幂等与并发安全：两个 verdict 同时
// 到达时只有一个能触发写报告；看门狗与 reporter 竞态时 done 不会被暂停。

// StartReportWriting marks a finding as writing and binds the reporter session.
// Returns true if this call performed the transition (none/paused/done → writing).
// A done→writing transition is a legitimate "resume rewrite" (reporter 重跑).
func (d *DB) StartReportWriting(id int64, sessionKey string) (bool, error) {
	res, err := d.Exec(`UPDATE findings
		SET report_state=$2, report_started_at=now(), report_session_key=$3
		WHERE id=$1 AND COALESCE(report_state,'none') IN ('none','paused','done')`,
		id, ReportWriting, sessionKey)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// MarkReportDone marks a finding's report as done. Called together with the
// report body write; also clears the bound session and started_at.
func (d *DB) MarkReportDone(id int64) error {
	_, err := d.Exec(`UPDATE findings
		SET report_state=$2, report_started_at=NULL, report_session_key=''
		WHERE id=$1`, id, ReportDone)
	return err
}

// PauseStaleReportWriting moves findings whose report has been writing longer
// than timeout but whose report body is still empty into paused. Returns the
// finding ids actually paused (for the watchdog to cancel reporter sessions).
// A written report body is never paused; concurrent done-writes win.
func (d *DB) PauseStaleReportWriting(timeout time.Duration, now time.Time) ([]int64, error) {
	cutoff := now.Add(-timeout)
	rows, err := d.Query(`UPDATE findings
		SET report_state=$1
		WHERE COALESCE(report_state,'none')=$2
		  AND report_started_at IS NOT NULL
		  AND report_started_at < $3
		  AND COALESCE(report,'')=''
		RETURNING id`, ReportPaused, ReportWriting, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// PauseReportWriting manually pauses a writing finding (writing→paused, CAS).
// Returns true if the transition happened. Used by the manual pause API; the
// caller cancels the bound reporter session afterwards on a best-effort basis.
func (d *DB) PauseReportWriting(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE findings
		SET report_state=$2, report_session_key=''
		WHERE id=$1 AND COALESCE(report_state,'none')=$3`,
		id, ReportPaused, ReportWriting)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PrepareReportResume moves a paused finding back to writing with a fresh
// started_at so the watchdog starts a new window, and clears the stale session
// key. Returns true if the finding was actually paused.
func (d *DB) PrepareReportResume(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE findings
		SET report_state=$2, report_started_at=now(), report_session_key=''
		WHERE id=$1 AND COALESCE(report_state,'none')=$3`,
		id, ReportWriting, ReportPaused)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ReportSessionKey returns the reporter session key currently bound to a finding.
func (d *DB) ReportSessionKey(id int64) (string, error) {
	var key string
	err := d.QueryRow(`SELECT COALESCE(report_session_key,'') FROM findings WHERE id=$1`, id).Scan(&key)
	return key, err
}

// MarkReportDoneByNodeID is the same transition keyed by exploration node id,
// used by update_finding_report (whose public "finding_id" arg is really a node id).
func (d *DB) MarkReportDoneByNodeID(nodeID int64) error {
	_, err := d.Exec(`UPDATE findings SET report_state=$1, report_session_key='' WHERE node_id=$2 AND report_state<>$1`,
		ReportDone, nodeID)
	return err
}

// ReportStateOf returns the current report writing state for a finding.
func (d *DB) ReportStateOf(id int64) (string, error) {
	var state string
	err := d.QueryRow(`SELECT COALESCE(report_state,'none') FROM findings WHERE id=$1`, id).Scan(&state)
	return state, err
}

// BindReportSession attributes a running reporter conversation to every
// writing finding of the task that has no session bound yet. Called from
// runTriggeredRun once the conversation id is known. A merged reporter run
// (one conversation for several verdicts) binds the same session to all of them,
// so cancelling that session stops every stale report.
func (d *DB) BindReportSession(taskID, sessionID int64) (int64, error) {
	res, err := d.Exec(`UPDATE findings
		SET report_session_key=$2
		WHERE task_id=$1
		  AND COALESCE(report_state,'none')=$3
		  AND COALESCE(report_session_key,'')=''`,
		taskID, strconv.FormatInt(sessionID, 10), ReportWriting)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReportSessionKeys resolves the reporter session ids for paused findings,
// used by the watchdog to cancel their still-running triggered runs.
func (d *DB) ReportSessionKeys(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT DISTINCT report_session_key FROM findings
		WHERE id = ANY($1::bigint[]) AND COALESCE(report_session_key,'')<>''`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if n, e := strconv.ParseInt(s, 10, 64); e == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out, rows.Err()
}
