package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestReportPauseResumeControl exercises pauseReport/resumeReport: manual
// pause (CAS), idempotency, terminal gate, race-to-done fallback, and resume.
func TestReportPauseResumeControl(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("report control task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer m.pg.DeleteTask(taskID)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx}

	mk := func(status, state string) int64 {
		nid, e := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
		if e != nil {
			t.Fatal(e)
		}
		fid, e := m.pg.AddFinding(taskID, nid, "test", "x", db.SeverityHigh, "s", "", "worker", nil)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := m.pg.Exec(`UPDATE findings SET report_state=$2, report_started_at=now() WHERE id=$1`, fid, state); e != nil {
			t.Fatal(e)
		}
		if status != "" {
			if _, e := m.pg.Exec(`UPDATE findings SET status=$2 WHERE id=$1`, fid, status); e != nil {
				t.Fatal(e)
			}
		}
		return fid
	}

	call := func(h http.HandlerFunc, id int64) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.SetPathValue("id", strconv.FormatInt(id, 10))
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
	stateOf := func(id int64) string {
		st, e := m.pg.ReportStateOf(id)
		if e != nil {
			t.Fatal(e)
		}
		return st
	}

	// 1) pause: writing → paused, changed=true; repeat → idempotent changed=false
	a := mk("", db.ReportWriting)
	rec := call(s.pauseReport, a)
	if rec.Code != 200 {
		t.Fatalf("pause status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["changed"] != true || stateOf(a) != db.ReportPaused {
		t.Fatalf("pause resp=%v state=%s", resp, stateOf(a))
	}
	rec = call(s.pauseReport, a)
	if rec.Code != 200 || stateOf(a) != db.ReportPaused {
		t.Fatalf("repeat pause status=%d state=%s", rec.Code, stateOf(a))
	}

	// 2) pause a done finding → stays done (no transition)
	d := mk("", db.ReportDone)
	rec = call(s.pauseReport, d)
	if rec.Code != 200 || stateOf(d) != db.ReportDone {
		t.Fatalf("pause done status=%d state=%s", rec.Code, stateOf(d))
	}

	// 3) resume: paused → writing, changed=true
	rec = call(s.resumeReport, a)
	if rec.Code != 200 {
		t.Fatalf("resume status=%d body=%s", rec.Code, rec.Body.String())
	}
	if stateOf(a) != db.ReportWriting {
		t.Fatalf("after resume state=%s", stateOf(a))
	}

	// 4) resume terminal finding → 409
	term := mk(db.FindingConfirmed, db.ReportPaused)
	rec = call(s.resumeReport, term)
	if rec.Code != http.StatusConflict {
		t.Fatalf("resume terminal status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}

	// 5) race: paused but report body already present → straight to done
	race := mk("", db.ReportPaused)
	if _, e := m.pg.Exec(`UPDATE findings SET report='already written' WHERE id=$1`, race); e != nil {
		t.Fatal(e)
	}
	rec = call(s.resumeReport, race)
	if rec.Code != 200 || stateOf(race) != db.ReportDone {
		t.Fatalf("race resume status=%d state=%s body=%s", rec.Code, stateOf(race), rec.Body.String())
	}
}
