package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Report represents a fedguard scan report
type Report struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Project     string    `json:"project"`
	Files       int       `json:"files_scanned"`
	Findings    []Finding `json:"findings"`
	Status      string    `json:"status"` // compliant, at-risk, non-compliant
	Score       int       `json:"score"`  // 0-100
	Duration    string    `json:"duration"`
}

type Finding struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"` // critical, high, medium, low
	File     string `json:"file"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
	Category string `json:"category"` // secrets, encryption, access, logging
}

type Summary struct {
	TotalReports     int            `json:"total_reports"`
	Compliant        int            `json:"compliant_count"`
	AtRisk           int            `json:"at_risk_count"`
	NonCompliant     int            `json:"non_compliant_count"`
	FindingsBySeverity map[string]int `json:"findings_by_severity"`
	FindingsByCategory map[string]int `json:"findings_by_category"`
	AverageScore     float64        `json:"average_score"`
	LastScan         time.Time      `json:"last_scan"`
}

type ReportStore struct {
	reportsDir string
}

func NewReportStore(dir string) *ReportStore {
	return &ReportStore{reportsDir: dir}
}

func (s *ReportStore) GetAll() ([]Report, error) {
	// Mock data for demo - in production, read from JSON files
	reports := []Report{
		{
			ID:        "scan-001",
			Timestamp: time.Now().Add(-24 * time.Hour),
			Project:   "api-service",
			Files:     45,
			Score:     78,
			Status:    "at-risk",
			Findings: []Finding{
				{ID: "f1", RuleID: "secrets-001", Severity: "high", File: "config.yml", Line: 12, Message: "Hardcoded API key detected", Category: "secrets"},
				{ID: "f2", RuleID: "encrypt-002", Severity: "medium", File: "auth.go", Line: 45, Message: "Weak cipher suite", Category: "encryption"},
			},
		},
		{
			ID:        "scan-002", 
			Timestamp: time.Now().Add(-48 * time.Hour),
			Project:   "frontend-app",
			Files:     32,
			Score:     92,
			Status:    "compliant",
			Findings:  []Finding{},
		},
		{
			ID:        "scan-003",
			Timestamp: time.Now(),
			Project:   "payment-processor",
			Files:     67,
			Score:     45,
			Status:    "non-compliant",
			Findings: []Finding{
				{ID: "f3", RuleID: "secrets-001", Severity: "critical", File: ".env", Line: 3, Message: "Database password in plaintext", Category: "secrets"},
				{ID: "f4", RuleID: "access-003", Severity: "high", File: "main.go", Line: 89, Message: "Missing authorization check", Category: "access"},
				{ID: "f5", RuleID: "logging-001", Severity: "medium", File: "handlers.go", Line: 23, Message: "Sensitive data in logs", Category: "logging"},
			},
		},
	}
	return reports, nil
}

func (s *ReportStore) GetByID(id string) (*Report, error) {
	reports, _ := s.GetAll()
	for _, r := range reports {
		if r.ID == id {
			return &r, nil
		}
	}
	return nil, fmt.Errorf("report not found")
}

type Handler struct {
	store *ReportStore
}

func NewHandler(store *ReportStore) *Handler {
	return &Handler{store: store}
}

func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (h *Handler) ListReports(w http.ResponseWriter, r *http.Request) {
	reports, err := h.store.GetAll()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reports)
}

func (h *Handler) GetReport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/reports/")
	report, err := h.store.GetByID(id)
	if err != nil {
		http.Error(w, err.Error(), 404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

func (h *Handler) Summary(w http.ResponseWriter, r *http.Request) {
	reports, _ := h.store.GetAll()
	
	summary := Summary{
		TotalReports:       len(reports),
		FindingsBySeverity: make(map[string]int),
		FindingsByCategory: make(map[string]int),
	}
	
	var totalScore int
	for _, r := range reports {
		switch r.Status {
		case "compliant":
			summary.Compliant++
		case "at-risk":
			summary.AtRisk++
		case "non-compliant":
			summary.NonCompliant++
		}
		totalScore += r.Score
		
		for _, f := range r.Findings {
			summary.FindingsBySeverity[f.Severity]++
			summary.FindingsByCategory[f.Category]++
		}
		
		if r.Timestamp.After(summary.LastScan) {
			summary.LastScan = r.Timestamp
		}
	}
	
	if len(reports) > 0 {
		summary.AverageScore = float64(totalScore) / float64(len(reports))
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(summary)
}

func (h *Handler) Trends(w http.ResponseWriter, r *http.Request) {
	// Mock trend data
	trends := []map[string]interface{}{
		{"date": "2026-02-20", "score": 65, "findings": 12},
		{"date": "2026-02-21", "score": 72, "findings": 8},
		{"date": "2026-02-22", "score": 68, "findings": 10},
		{"date": "2026-02-23", "score": 78, "findings": 5},
		{"date": "2026-02-24", "score": 85, "findings": 3},
		{"date": "2026-02-25", "score": 82, "findings": 4},
		{"date": "2026-02-26", "score": 88, "findings": 2},
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(trends)
}