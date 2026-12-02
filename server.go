package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/TwiN/go-color"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

func getScans(db *sql.DB) ([]map[string]interface{}, error) {
	rows, err := db.Query(`
        SELECT s.scan_id, s.start_time, s.end_time, s.parameters,
               r.result_id, r.host, r.port, r.is_honeypot, r.honeypot_type, r.confidence, r.comment, r.detection_time, r.shodan_info
        FROM scans s
        LEFT JOIN scan_results r ON s.scan_id = r.scan_id
        ORDER BY s.scan_id, r.result_id
    `)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scans = make(map[int64]map[string]interface{})
	for rows.Next() {
		var scanID int64
		var startTime, endTime, detectionTime sql.NullString
		var resultID sql.NullInt64
		var host sql.NullString
		var port sql.NullInt64
		var parameters string
		var isHoneypot sql.NullBool
		var honeypotType sql.NullString
		var confidence sql.NullString
		var comment sql.NullString
		var shodanInfoJSON sql.NullString

		err = rows.Scan(&scanID, &startTime, &endTime, &parameters, &resultID, &host, &port, &isHoneypot, &honeypotType, &confidence, &comment, &detectionTime, &shodanInfoJSON)
		if err != nil {
			return nil, err
		}

		scan, exists := scans[scanID]
		if !exists {
			scan = make(map[string]interface{})
			scan["scan_id"] = scanID
			scan["start_time"] = startTime.String
			scan["end_time"] = endTime.String
			scan["results"] = make([]map[string]interface{}, 0)
			scan["target_hosts"] = extractHostsFromParameters(parameters)
			scan["target_ports"] = extractPortsFromParameters(parameters)
		}

		if host.Valid && port.Valid {
			result := map[string]interface{}{
				"result_id":      resultID.Int64,
				"host":           host.String,
				"port":           int(port.Int64),
				"is_honeypot":    isHoneypot.Bool,
				"honeypot_type":  honeypotType.String,
				"confidence":     confidence.String,
				"comment":        comment.String,
				"detection_time": detectionTime.String,
				"shodan_info":    shodanInfoJSON.String, // Use the String field for Shodan info
			}
			scan["results"] = append(scan["results"].([]map[string]interface{}), result)
		}

		scans[scanID] = scan
	}

	var scanSlice []map[string]interface{}
	for _, scan := range scans {
		scanSlice = append(scanSlice, scan)
	}

	return scanSlice, nil
}

func scanHandler(w http.ResponseWriter, r *http.Request) {
	db, err := initializeDatabase(*databaseFile)
	if err != nil {
		log.Print(color.Ize(color.Red, fmt.Sprintf("Error initializing database: %s", err)))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	defer db.Close()

	if *verbose {
		log.Print(color.Ize(color.White, "Received request: "+r.URL.String()))
	}

	checkPing, _ := strconv.ParseBool(r.URL.Query().Get("checkPing"))
	bypassPortCheck, _ := strconv.ParseBool(r.URL.Query().Get("bypassPortCheck"))
	threads, err := strconv.Atoi(r.URL.Query().Get("threads"))
	if err != nil || threads <= 0 {
		threads = 1
	}
	sigWorkersParam, err := strconv.Atoi(r.URL.Query().Get("sigWorkers"))
	if err != nil || sigWorkersParam <= 0 {
		sigWorkersParam = *sigWorkers
	}

	hosts, err := parseHostInput(r.URL.Query().Get("host"))
	if err != nil {
		log.Print(color.Ize(color.Red, "Error parsing host input: "+err.Error()))
		return
	}

	ports, err := parsePortInput(r.URL.Query().Get("port"))
	if err != nil {
		log.Print(color.Ize(color.Red, "Error parsing port input: "+err.Error()))
		return
	}

	proto := r.URL.Query().Get("proto")
	if proto == "" {
		proto = "tcp"
	}
	username := r.URL.Query().Get("username")
	password := r.URL.Query().Get("password")
	timeout, _ := strconv.Atoi(r.URL.Query().Get("timeout"))
	if timeout == 0 {
		timeout = 5
	}

	signatures, err := readSignatures(*signatureFile)
	if err != nil {
		log.Print(color.Ize(color.Red, "Error reading signatures: "+err.Error()))
		return
	}

	var responsiveHosts []string
	if checkPing {
		log.Print(color.Ize(color.Blue, "Ping check enabled. Starting to ping hosts."))
		var pingWg sync.WaitGroup
		var pingMu sync.Mutex
		answered := make(map[string]bool)
		for _, host := range hosts {
			pingWg.Add(1)
			go func(h string) {
				defer pingWg.Done()
				log.Print(color.Ize(color.Blue, "Pinging host: "+h))
				if hostRespondsToPing(h, timeout) {
					pingMu.Lock()
					answered[h] = true
					pingMu.Unlock()
					if *verbose {
						log.Print(color.Ize(color.Green, "Host "+h+" responds to ping"))
					}
				} else {
					log.Print(color.Ize(color.Yellow, "No response from host: "+h))
				}
			}(host)
		}
		pingWg.Wait()
		// Keep the input order
		for _, h := range hosts {
			if answered[h] {
				responsiveHosts = append(responsiveHosts, h)
			}
		}
		log.Print(color.Ize(color.Blue, "Ping check completed."))
	} else {
		responsiveHosts = hosts
	}

	totalWorkUnits := len(responsiveHosts) * len(ports)
	// One slot per work unit keeps hosts, ports and detections in a stable order
	unitResults := make([][]DetectionResult, totalWorkUnits)
	var scanWg sync.WaitGroup
	for i := 0; i < threads; i++ {
		scanWg.Add(1)
		go func(threadID int) {
			defer scanWg.Done()
			for j := threadID; j < totalWorkUnits; j += threads {
				hostIndex := j / len(ports)
				portIndex := j % len(ports)
				if hostIndex < len(responsiveHosts) {
					host := responsiveHosts[hostIndex]
					port := ports[portIndex]
					if *verbose {
						log.Print(color.Ize(color.Blue, "Processing host: "+host+" on port "+strconv.Itoa(port)))
					}
					unitResults[j] = detectHoneypot(host, []int{port}, proto, signatures, timeout, bypassPortCheck, shodanClient, username, password, sigWorkersParam)
				}
			}
		}(i)
	}

	scanWg.Wait()

	var finalResults []DetectionResult
	for _, results := range unitResults {
		finalResults = append(finalResults, results...)
	}

	startTime := time.Now()
	scanParameters := r.URL.String()
	scanID, err := insertScanData(db, startTime, scanParameters)
	if err != nil {
		log.Print(color.Ize(color.Red, "Error inserting scan data: "+err.Error()))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = insertScanResults(db, scanID, finalResults)
	if err != nil {
		log.Print(color.Ize(color.Red, "Error inserting scan results: "+err.Error()))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	endTime := time.Now()
	err = updateScanStatus(db, scanID, endTime)
	if err != nil {
		log.Print(color.Ize(color.Red, "Error updating scan status: "+err.Error()))
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(finalResults)
}

// signaturesHandler returns the loaded signatures as JSON for the web interface
func signaturesHandler(w http.ResponseWriter, r *http.Request) {
	signatures, err := readSignatures(*signatureFile)
	if err != nil {
		http.Error(w, "Error reading signatures: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(signatures.Signatures)
}

// testSignatureHandler runs a single signature against one host and port, without
// saving to the database, so a signature can be checked against a honeypot and a
// genuine service before it is submitted
func testSignatureHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	signatures, err := readSignatures(*signatureFile)
	if err != nil {
		http.Error(w, "Error reading signatures: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var selected Signatures
	for _, s := range signatures.Signatures {
		if s.ID == q.Get("id") {
			selected.Signatures = append(selected.Signatures, s)
		}
	}
	if len(selected.Signatures) == 0 {
		http.Error(w, "Unknown signature id", http.StatusNotFound)
		return
	}
	port, err := strconv.Atoi(q.Get("port"))
	if err != nil || port <= 0 || port > 65535 {
		http.Error(w, "Invalid port", http.StatusBadRequest)
		return
	}
	host := q.Get("host")
	if net.ParseIP(host) == nil {
		http.Error(w, "Invalid host (IP address required)", http.StatusBadRequest)
		return
	}
	timeout, _ := strconv.Atoi(q.Get("timeout"))
	if timeout <= 0 {
		timeout = 5
	}
	workers, err := strconv.Atoi(q.Get("sigWorkers"))
	if err != nil || workers <= 0 {
		workers = *sigWorkers
	}
	results := detectHoneypot(host, []int{port}, "tcp", selected, timeout, true, nil, q.Get("username"), q.Get("password"), workers)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(results)
}
