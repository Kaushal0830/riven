package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"os/exec"
)

func vulnerableHandlers(db *sql.DB) {
	http.HandleFunc("/go/orders", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		// TRUE POSITIVE: Go SQLi via fmt.Sprintf
		rows, _ := db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = '%s'", id))
		_ = rows
	})

	http.HandleFunc("/go/ping", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		// TRUE POSITIVE: Go Command Injection via sh -c
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
		_, _ = w.Write(out)
	})
}

func insecureTLSClient() *http.Client {
	// TRUE POSITIVE: Disabled TLS verification
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

func renderBioUnsafe(bio string) template.HTML {
	// TRUE POSITIVE: Unescaped template.HTML XSS
	return template.HTML(bio)
}

func safeGoControls(db *sql.DB, id string, host string) {
	// TRUE NEGATIVE: Parameterized SQL + safe direct exec.Command
	_, _ = db.Query("SELECT * FROM orders WHERE id = $1", id)
	_, _ = exec.Command("ping", "-c", "1", host).CombinedOutput()
}
