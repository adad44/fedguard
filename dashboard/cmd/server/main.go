package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/adad44/fedguard/dashboard/internal/api"
)

func main() {
	port := os.Getenv("FEDGUARD_DASHBOARD_PORT")
	if port == "" {
		port = "8080"
	}

	reportsDir := os.Getenv("FEDGUARD_REPORTS_DIR")
	if reportsDir == "" {
		reportsDir = "./reports"
	}

	store := api.NewReportStore(reportsDir)
	handler := api.NewHandler(store)

	// Static files
	fs := http.FileServer(http.Dir("./dashboard/web/static"))
	http.Handle("/static/", http.StripPrefix("/static/", fs))

	// API routes
	http.HandleFunc("/api/health", handler.Health)
	http.HandleFunc("/api/reports", handler.ListReports)
	http.HandleFunc("/api/reports/", handler.GetReport)
	http.HandleFunc("/api/summary", handler.Summary)
	http.HandleFunc("/api/trends", handler.Trends)

	// Serve dashboard
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "./dashboard/web/index.html")
	})

	log.Printf("FedGuard Dashboard starting on :%s", port)
	log.Printf("Reports directory: %s", reportsDir)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
