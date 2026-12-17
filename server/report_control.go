package server

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// reportResumeMessage 告诉重跑的 reporter：这是人工恢复，直接对指定 finding
// 读证据并重写报告。finding_node_id 用于写报告，finding_id 用于读流量。
func reportResumeMessage(findingID, nodeID int64) string {
	return fmt.Sprintf("这是一次人工恢复：报告撰写先前因超时或手动暂停而中止，现要求你重新为指定漏洞撰写报告。"+
		"finding_id=%d（用于 get_finding_traffic 读取证据及 version，空清单照常写报告），"+
		"finding_node_id=%d（用于 update_finding_report 的 finding_id 参数）。"+
		"先核实并关联本次漏洞流量，读取节点详情(finding_node_id)，然后调用 update_finding_report(finding_id=%d, report, evidence_version=实际版本) 保存。"+
		"报告头部标注评判置信，若置信偏低注明「需要人工复核」，不要自行改等级或判误报。",
		findingID, nodeID, nodeID)
}

// pauseReport: writing→paused（CAS）。先取会话 key，再 CAS 改状态，最后尽力取消 reporter run。
func (s *Server) pauseReport(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	key, err := s.m.pg.ReportSessionKey(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ok, err := s.m.pg.PauseReportWriting(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		// already paused / done / none — return current state for idempotency.
		state, _ := s.m.pg.ReportStateOf(id)
		writeJSON(w, 200, map[string]any{"finding_id": id, "report_state": state, "changed": false})
		return
	}
	if n, e := strconv.ParseInt(key, 10, 64); e == nil && n > 0 {
		s.cancelConversation(n)
	}
	writeJSON(w, 200, map[string]any{"finding_id": id, "report_state": db.ReportPaused, "changed": true})
}

// resumeReport: paused→writing（CAS），race 兜底直接 done，然后重新触发 reporter 重写报告。
func (s *Server) resumeReport(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if db.IsTerminalFindingStatus(f.Status) {
		writeErr(w, 409, "漏洞已结案，不能恢复报告撰写")
		return
	}
	// race: 老会话其实写成功了但看门狗抢先置 paused —— 直接收尾，不重复触发。
	if strings.TrimSpace(f.Report) != "" && f.ReportState == db.ReportPaused {
		if err := s.m.pg.MarkReportDone(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"finding_id": id, "report_state": db.ReportDone, "changed": false})
		return
	}
	ok, err := s.m.pg.PrepareReportResume(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		state, _ := s.m.pg.ReportStateOf(id)
		writeJSON(w, 200, map[string]any{"finding_id": id, "report_state": state, "changed": false})
		return
	}
	// 重新触发 reporter；触发链会新建会话并由 runTriggeredRun 绑定回该 finding。
	// 注意：不能只看内存 manager（重启后历史任务不在内存里，会静默不 fire 还返 200），
	// 内存没命中要回落数据库取任务描述。
	if f.TaskID != nil && f.NodeID != nil {
		taskID := *f.TaskID
		desc, goal := "", ""
		if t, found := s.m.Task(strconv.FormatInt(taskID, 10)); found && t != nil {
			desc, goal = t.Description, t.Goal
		} else if t, gerr := s.m.pg.GetTask(taskID); gerr == nil && t != nil {
			desc, goal = t.Description, t.Goal
		} else {
			log.Printf("[report-state] resume finding %d: 取任务 %d 上下文失败，仍按空上下文触发", id, taskID)
		}
		s.StartTriggeredRun("reporter",
			fmt.Sprintf("报告恢复 · finding#%d", id),
			reportResumeMessage(id, *f.NodeID),
			taskID, false, desc, goal)
	}
	writeJSON(w, 200, map[string]any{"finding_id": id, "report_state": db.ReportWriting, "changed": true})
}
