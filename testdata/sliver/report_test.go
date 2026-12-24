//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatrixCoverage(t *testing.T) {
	cases, err := matrixCases("mtls,wg,http", "session,beacon")
	if err != nil || len(cases) != 12 {
		t.Fatalf("matrix: %d cases, %v", len(cases), err)
	}
	seen := make(map[string]bool)
	for _, c := range cases {
		if seen[c.name()] || c.Status != "not_run" {
			t.Fatalf("duplicate or already completed case: %+v", c)
		}
		seen[c.name()] = true
	}
	for _, name := range []string{"mtls-session-none", "mtls-session-aplib", "wg-beacon-aplib", "http-beacon-aplib"} {
		if !seen[name] {
			t.Errorf("missing %s", name)
		}
	}
	filtered, err := matrixCases("http", "beacon")
	if err != nil || len(filtered) != 2 || filtered[0].Compression != "none" || filtered[1].Compression != "aplib" {
		t.Fatalf("filter must retain both compression settings: %+v, %v", filtered, err)
	}
	for _, invalid := range []string{"", "mtls,mtls", "dns", "mtls,"} {
		if _, err := matrixCases(invalid, "session"); err == nil {
			t.Errorf("accepted invalid transport selection %q", invalid)
		}
	}
	if _, err := matrixCases("mtls", "interactive"); err == nil {
		t.Error("accepted invalid implant mode")
	}
}

func TestMatrixRequiresEveryCaseToPass(t *testing.T) {
	cases, _ := matrixCases("mtls", "session")
	for _, statuses := range [][2]string{{"pass", "not_run"}, {"fail", "pass"}, {"pass", "unknown"}} {
		cases[0].Status, cases[1].Status = statuses[0], statuses[1]
		if matrixError(cases) == nil {
			t.Errorf("accepted incomplete matrix %v", statuses)
		}
	}
	cases[0].Status, cases[1].Status = "pass", "pass"
	if err := matrixError(cases); err != nil {
		t.Fatal(err)
	}
	if matrixError(nil) == nil {
		t.Error("accepted an empty matrix")
	}
}

func TestCoverageRetainsFailuresAndMissingCases(t *testing.T) {
	cases, _ := matrixCases("mtls,wg,http", "session,beacon")
	cases[0].Status = "pass"
	cases[1].Status, cases[1].Detail = "fail", "runner | exited\n<unexpected>"
	dir := t.TempDir()
	if err := writeReport(dir, "amd64", cases); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Required int          `json:"required"`
		Passed   int          `json:"passed"`
		Failed   int          `json:"failed"`
		NotRun   int          `json:"not_run"`
		Cases    []caseResult `json:"cases"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Required != 12 || report.Passed != 1 || report.Failed != 1 || report.NotRun != 10 || len(report.Cases) != 12 {
		t.Fatalf("incorrect coverage: %+v", report)
	}
	md, err := os.ReadFile(filepath.Join(dir, "coverage.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "runner \\| exited<br>&lt;unexpected&gt;") {
		t.Fatalf("failure detail is not safely preserved in the table: %s", md)
	}
}
