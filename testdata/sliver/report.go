//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
)

type caseResult struct {
	Transport     string `json:"transport"`
	Mode          string `json:"implant_mode"`
	Compression   string `json:"compression"`
	Status        string `json:"status"`
	DurationMS    int64  `json:"duration_ms"`
	Detail        string `json:"detail,omitempty"`
	LibrarySHA256 string `json:"library_sha256,omitempty"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
	PayloadBytes  int64  `json:"payload_bytes,omitempty"`
}

func (c caseResult) name() string {
	return c.Transport + "-" + c.Mode + "-" + c.Compression
}

func matrixCases(transports, modes string) ([]caseResult, error) {
	selectedTransports, err := selection(transports, []string{"mtls", "wg", "http"})
	if err != nil {
		return nil, fmt.Errorf("transports: %w", err)
	}
	selectedModes, err := selection(modes, []string{"session", "beacon"})
	if err != nil {
		return nil, fmt.Errorf("implant modes: %w", err)
	}
	var cases []caseResult
	for _, transport := range selectedTransports {
		for _, mode := range selectedModes {
			for _, compression := range []string{"none", "aplib"} {
				cases = append(cases, caseResult{Transport: transport, Mode: mode, Compression: compression, Status: "not_run"})
			}
		}
	}
	return cases, nil
}

func selection(value string, allowed []string) ([]string, error) {
	seen := make(map[string]bool)
	var selected []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		valid := false
		for _, candidate := range allowed {
			valid = valid || name == candidate
		}
		if !valid || seen[name] {
			return nil, fmt.Errorf("invalid or duplicate value %q; choose from %s", name, strings.Join(allowed, ","))
		}
		seen[name] = true
		selected = append(selected, name)
	}
	return selected, nil
}

func countCases(cases []caseResult) (passed, failed, notRun int) {
	for _, c := range cases {
		switch c.Status {
		case "pass":
			passed++
		case "fail":
			failed++
		default:
			notRun++
		}
	}
	return
}

func matrixError(cases []caseResult) error {
	passed, failed, notRun := countCases(cases)
	if len(cases) == 0 || passed != len(cases) {
		return fmt.Errorf("%d/%d cases passed (%d failed, %d not run)", passed, len(cases), failed, notRun)
	}
	return nil
}

func writeReport(dir, arch string, cases []caseResult) error {
	passed, failed, notRun := countCases(cases)
	report := struct {
		SchemaVersion int          `json:"schema_version"`
		OS            string       `json:"os"`
		Arch          string       `json:"arch"`
		Required      int          `json:"required"`
		Passed        int          `json:"passed"`
		Failed        int          `json:"failed"`
		NotRun        int          `json:"not_run"`
		Cases         []caseResult `json:"cases"`
	}{1, "linux", arch, len(cases), passed, failed, notRun, cases}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "coverage.json"), append(data, '\n'), 0o600); err != nil {
		return err
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# Sliver E2E: linux/%s\n\n%d/%d passed; %d failed; %d not run.\n\n", arch, passed, len(cases), failed, notRun)
	md.WriteString("Each passing case registered and returned the exact Ping nonce. Encoders are outside this matrix.\n\n")
	md.WriteString("| Transport | Mode | Compression | Result | Time (ms) | Detail |\n|---|---|---|---|---:|---|\n")
	escape := strings.NewReplacer("|", "\\|", "\r", "", "\n", "<br>")
	for _, c := range cases {
		fmt.Fprintf(&md, "| %s | %s | %s | %s | %d | %s |\n", c.Transport, c.Mode, c.Compression,
			strings.ToUpper(c.Status), c.DurationMS, escape.Replace(html.EscapeString(c.Detail)))
	}
	return os.WriteFile(filepath.Join(dir, "coverage.md"), []byte(md.String()), 0o600)
}
