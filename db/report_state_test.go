package db

import (
	"strconv"
	"testing"
	"time"
)

func newReportStateFinding(t *testing.T, d *DB) int64 {
	t.Helper()
	id, err := d.AddFinding(0, 0, "test", "", SeverityHigh, "s", "", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, id) })
	return id
}

func TestReportStateMachineLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	id := newReportStateFinding(t, d)

	// 初始 none
	state, err := d.ReportStateOf(id)
	if err != nil || state != ReportNone {
		t.Fatalf("initial state=%q err=%v, want none", state, err)
	}

	// none→writing 绑定 session
	ok, err := d.StartReportWriting(id, "session-A")
	if err != nil || !ok {
		t.Fatalf("StartReportWriting: ok=%v err=%v", ok, err)
	}
	state, _ = d.ReportStateOf(id)
	key, _ := d.ReportSessionKey(id)
	if state != ReportWriting || key != "session-A" {
		t.Fatalf("after start state=%q key=%q", state, key)
	}

	// 重复 verdict：writing 状态下再次触发不应改写 session（幂等，防两个 AI 抢写）
	ok, err = d.StartReportWriting(id, "session-B")
	if err != nil || ok {
		t.Fatalf("re-entrant StartReportWriting should no-op: ok=%v err=%v", ok, err)
	}
	key, _ = d.ReportSessionKey(id)
	if key != "session-A" {
		t.Fatalf("session overwritten by concurrent verdict: %q", key)
	}

	// 报告写完 → done，session 清空
	if err := d.MarkReportDone(id); err != nil {
		t.Fatal(err)
	}
	state, _ = d.ReportStateOf(id)
	key, _ = d.ReportSessionKey(id)
	if state != ReportDone || key != "" {
		t.Fatalf("after done state=%q key=%q", state, key)
	}
}

func TestPauseStaleReportWriting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	stale := newReportStateFinding(t, d)
	fresh := newReportStateFinding(t, d)
	written := newReportStateFinding(t, d)

	for _, id := range []int64{stale, fresh, written} {
		if _, err := d.StartReportWriting(id, "s"); err != nil {
			t.Fatal(err)
		}
	}
	// stale 的 started_at 拨到 2 小时前
	if _, err := d.Exec(`UPDATE findings SET report_started_at=now() - interval '2 hours' WHERE id=$1`, stale); err != nil {
		t.Fatal(err)
	}
	// written 虽然超时，但已有报告正文，不能被暂停
	if _, err := d.Exec(`UPDATE findings SET report_started_at=now() - interval '2 hours', report='已写好的报告' WHERE id=$1`, written); err != nil {
		t.Fatal(err)
	}

	ids, err := d.PauseStaleReportWriting(30*time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hit := map[int64]bool{}
	for _, id := range ids {
		hit[id] = true
	}
	if !hit[stale] || hit[fresh] || hit[written] {
		t.Fatalf("pause set wrong: got %v, want only stale=%d", ids, stale)
	}
	state, _ := d.ReportStateOf(stale)
	if state != ReportPaused {
		t.Fatalf("stale state=%q want paused", state)
	}
}

func TestReportResumeAndDoneNotPaused(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	id := newReportStateFinding(t, d)

	if _, err := d.StartReportWriting(id, "old-session"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET report_state=$1 WHERE id=$2`, ReportPaused, id); err != nil {
		t.Fatal(err)
	}

	ok, err := d.PrepareReportResume(id)
	if err != nil || !ok {
		t.Fatalf("PrepareReportResume ok=%v err=%v", ok, err)
	}
	state, _ := d.ReportStateOf(id)
	key, _ := d.ReportSessionKey(id)
	if state != ReportWriting || key != "" {
		t.Fatalf("after resume state=%q key=%q", state, key)
	}

	// 重复恢复：writing 态下再恢复应 no-op
	ok, err = d.PrepareReportResume(id)
	if err != nil || ok {
		t.Fatalf("re-entrant resume should no-op: ok=%v err=%v", ok, err)
	}

	// done 状态即使 started_at 超时也不会被暂停
	if err := d.MarkReportDone(id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET report_started_at=now() - interval '2 hours' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	ids, err := d.PauseStaleReportWriting(time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, paused := range ids {
		if paused == id {
			t.Fatalf("done finding must never be paused")
		}
	}
}

func TestValidReportState(t *testing.T) {
	for _, s := range []string{ReportNone, ReportWriting, ReportPaused, ReportDone} {
		if !ValidReportState(s) {
			t.Fatalf("%q should be valid", s)
		}
	}
	for _, s := range []string{"", "writing ", "PAUSED", "pending", "bogus"} {
		if ValidReportState(s) {
			t.Fatalf("%q should be invalid", s)
		}
	}
}

func TestBindReportSessionAndResolve(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	id := newReportStateFinding(t, d)
	task, err := d.CreateTask("report-session-test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := task.ID
	if _, err := d.Exec(`UPDATE findings SET task_id=$1 WHERE id=$2`, taskID, id); err != nil {
		t.Fatal(err)
	}
	if n, err := d.BindReportSession(taskID, 555); err != nil || n != 0 {
		t.Fatalf("pre-writing bind = %d,%v; want 0,nil", n, err)
	}
	if _, err := d.StartReportWriting(id, ""); err != nil {
		t.Fatal(err)
	}
	if n, err := d.BindReportSession(taskID, 555); err != nil || n != 1 {
		t.Fatalf("bind = %d,%v; want 1,nil", n, err)
	}
	// second bind is a no-op (already bound)
	if n, err := d.BindReportSession(taskID, 999); err != nil || n != 0 {
		t.Fatalf("re-bind = %d,%v; want 0,nil", n, err)
	}
	keys, err := d.ReportSessionKeys([]int64{id})
	if err != nil || len(keys) != 1 || keys[0] != 555 {
		t.Fatalf("keys = %v,%v; want [555]", keys, err)
	}
	if k, _ := d.ReportSessionKey(id); k != strconv.Itoa(555) {
		t.Fatalf("session key = %q; want 555", k)
	}
}
