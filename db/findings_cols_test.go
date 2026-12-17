package db

import "testing"

// countTopLevelCols counts comma-separated select items, ignoring commas inside
// parentheses such as COALESCE(a, b) and the traffic-count subquery.
func countTopLevelCols(s string) int {
	depth, n := 0, 1
	for _, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				n++
			}
		}
	}
	return n
}

type countingScanner struct{ got int }

func (c *countingScanner) Scan(dst ...any) error { c.got = len(dst); return nil }

// TestFindingSelectColsMatchScan guards the drift that broke the detail page in
// v0.3.23/v0.3.24: findingSelectCols gained columns while hand-written Scan
// destinations did not, so every detail lookup failed with
// "expected N destination arguments in Scan". Keep them in lockstep here.
func TestFindingSelectColsMatchScan(t *testing.T) {
	cols := countTopLevelCols(findingSelectCols)

	var plain countingScanner
	if _, err := scanFindingRow(&plain, false); err != nil {
		t.Fatalf("scanFindingRow(no report): %v", err)
	}
	if plain.got != cols {
		t.Fatalf("findingSelectCols has %d columns, scanFindingRow passes %d destinations", cols, plain.got)
	}

	var withReport countingScanner
	if _, err := scanFindingRow(&withReport, true); err != nil {
		t.Fatalf("scanFindingRow(with report): %v", err)
	}
	if withReport.got != cols+1 {
		t.Fatalf("with report: want %d destinations, got %d", cols+1, withReport.got)
	}
}
