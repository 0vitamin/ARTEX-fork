package server

import (
	"testing"
	"time"
)

// TestReportWatchdogSweepPausesStaleWriting proves the watchdog flips a
// writing finding whose report body is still empty after the timeout into
// paused, while a writing finding that already has a report (or is on time)
// is left alone.
func TestReportWatchdogSweepPausesStaleWriting(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := &Server{m: m}

	// finding A: writing, started 2h ago, empty report → must pause.
	// finding B: writing, started 2h ago, report present → keep writing.
	// finding C: writing, just started → keep writing.
	now := time.Now()
	mk := func(report string, started time.Time) int64 {
		id, err := m.pg.AddFinding(0, 0, "test", "", "high", "s", "", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, id) })
		if _, err := m.pg.Exec(`UPDATE findings SET report_state='writing', report_started_at=$2, report=$3 WHERE id=$1`, id, started, report); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := mk("", now.Add(-2*time.Hour))
	b := mk("existing report", now.Add(-2*time.Hour))
	c := mk("", now)

	s.reportWritingTimeout = time.Hour
	(&reportWatchdog{s: s}).sweep()

	stateOf := func(id int64) string {
		st, err := m.pg.ReportStateOf(id)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if got := stateOf(a); got != "paused" {
		t.Fatalf("stale empty-report finding should be paused, got %q", got)
	}
	if got := stateOf(b); got != "writing" {
		t.Fatalf("writing finding with a report body must not be paused, got %q", got)
	}
	if got := stateOf(c); got != "writing" {
		t.Fatalf("fresh writing finding must not be paused, got %q", got)
	}
}
