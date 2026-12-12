package main

import (
	"encoding/hex"
	"fmt"
	"github.com/TwiN/go-color"
	"github.com/gosnmp/gosnmp"
	"github.com/simonvetter/modbus"
	"github.com/tomsteele/go-shodan"
	"golang.org/x/crypto/ssh"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func isPublicIP(ip string) bool {
	parsedIP := net.ParseIP(ip)
	if parsedIP.IsLoopback() || parsedIP.IsPrivate() {
		return false
	}
	return true
}

func hostRespondsToPing(host string, timeout int) bool {
	if *verbose {
		fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Verbose] Checking if host %s responds to ping", host)))
	}

	cmd := exec.Command("ping", "-c", "1", "-W", strconv.Itoa(timeout), host)
	err := cmd.Run()
	return err == nil
}

// detectHoneypot runs the signatures against each port of a host. On the raw TCP/UDP
// path a port's signatures run through sigWorkers parallel workers (1 = one at a time).
func detectHoneypot(host string, ports []int, proto string, signatures Signatures, timeout int, bypassPortCheck bool, shodanClient *shodan.Client, username, password string, sigWorkers int) []DetectionResult {
	var results []DetectionResult
	detectionTime := time.Now()

	var shodanInfo *shodan.Host
	if *useShodan {
		if shodanClient != nil && isPublicIP(host) {
			var err error
			opts := url.Values{}
			shodanInfo, err = shodanClient.Host(host, opts)
			if err != nil {
				if *debug {
					fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug]Error fetching Shodan data for host %s: %s", host, err)))
				}
			}
		}
	}

	for _, port := range ports {
		var sshClient *ssh.Client
		var modbusClient *modbus.ModbusClient
		var isSSH, isModbus bool
		var err error

		if username != "" && password != "" && proto == "tcp" && port != 161 {
			isSSH = probeSSHServer(host, port, timeout)

			if isSSH {
				if *debug {
					fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Debug] SSH service detected on host %s:%d, attempting authentication", host, port)))
				}
				sshClient, err = authenticateSSH(host, port, username, password, timeout)
				if err != nil {
					if *debug {
						fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] SSH authentication failed for host %s:%d: %s", host, port, err)))
					}
					// Report the port rather than dropping it: a refused login is itself evidence of a genuine server
					results = append(results, DetectionResult{
						Host:          host,
						Port:          port,
						IsHoneypot:    false,
						Comment:       "SSH login refused",
						DetectionTime: detectionTime,
						ShodanInfo:    shodanInfo,
					})
					continue
				}
				defer sshClient.Close()
			}
		} else if port == 502 {
			isModbus = true
			modbusClient, err := setupModbusClient(host, port, time.Duration(timeout)*time.Second)
			if err != nil {
				if *debug {
					fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error setting up Modbus client for host %s: %s", host, err)))
				}
				continue
			}
			defer modbusClient.Close()
		}

		var snmpClient *gosnmp.GoSNMP
		if port == 161 {
			snmpClient, err = setupSNMPClient(host, timeout)
			if err != nil {
				if *debug {
					fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error setting up SNMP client for host %s: %s", host, err)))
				}
				continue
			}
			defer snmpClient.Conn.Close()
		}

		// The raw engine also runs on an authenticated SSH port: there it takes the signatures
		// that probe the service itself, and only shell-command signatures go over the session
		rawPath := !isModbus && port != 161
		var ps *portState
		if rawPath {
			sigs := portSignatures(signatures.Signatures, port, bypassPortCheck)
			if isSSH {
				var raw []HoneypotSignature
				for _, s := range sigs {
					if !isSSHExecSignature(s) {
						raw = append(raw, s)
					}
				}
				sigs = raw
			}
			ps = newPortState(limitsFor(timeout), sigs)
			// Results are added in signature order, whatever order the workers finish in
			for i, matched := range runPortSignatures(ps, host, port, proto, sigs, sigWorkers) {
				if matched {
					results = append(results, DetectionResult{
						Host:          host,
						Port:          port,
						IsHoneypot:    true,
						HoneypotType:  sigs[i].Name,
						Confidence:    sigs[i].Confidence,
						Comment:       sigs[i].Comment,
						DetectionTime: detectionTime,
						ShodanInfo:    shodanInfo,
					})
				}
			}
		}

		for _, signature := range signatures.Signatures {
			if rawPath && !isSSH {
				break
			}
			if isSSH && !isSSHExecSignature(signature) {
				continue
			}
			if bypassPortCheck || isPortMatch(port, signature.Port) {
				// SNMP (161) and Modbus (502) signatures send OIDs and register requests rather
				// than raw payloads, so only run them where the protocol client is in use
				if (signature.Port == "161" && port != 161) || (signature.Port == "502" && port != 502) {
					continue
				}
				if *verbose {
					fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Verbose] Testing signature '%s' on host %s:%d", signature.Name, host, port)))
				}

				// Some SSH honeypots (e.g. Cowrie) drop the connection after an exec
				// from the Go client, so use a fresh connection per signature
				if isSSH {
					if sshClient != nil {
						sshClient.Close()
					}
					sshClient, err = authenticateSSH(host, port, username, password, timeout)
					if err != nil {
						if *debug {
							fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] SSH re-authentication failed for signature '%s': %s", signature.Name, err)))
						}
						sshClient = nil
						continue
					}
				}

				signatureMatched := true
				randToken := newRandToken()
				elapsed := make([]time.Duration, len(signature.Steps))
				for i, step := range signature.Steps {
					step = applyRandToken(step, randToken)
					var response string
					start := time.Now()
					end := time.Time{}
					if port == 161 {
						response, err = sendSNMPRequest(snmpClient, step)
						if err != nil {
							if *debug {
								fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] SNMP request failed for signature '%s' on host %s:%d: %s", signature.Name, host, port, err)))
							}
							// A refused port (ICMP unreachable) is closed, not silent: fail the signature.
							// Otherwise (timeout) treat as no response, so only no-response steps can match
							if strings.Contains(err.Error(), "connection refused") {
								signatureMatched = false
								break
							}
							response = ""
						}
					} else if isModbus {
						var modbusResponse string
						modbusResponse, err := sendModbusRequest(modbusClient, step)
						if err != nil {
							if *debug {
								fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Modbus request failed for signature '%s' on host %s:%d: %s", signature.Name, host, port, err)))
							}
							// Treat as no response: only no-response steps can match
							modbusResponse = ""
						}
						response = modbusResponse
					} else if isSSH && sshClient != nil {
						response, err = executeSSHCommand(sshClient, step)
						if err != nil {
							if *debug {
								fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error executing SSH command: %s", err)))
							}
							// Match on any output received; fail the signature only if there was none
							if response == "" {
								signatureMatched = false
								break
							}
						}
					}

					// Default to false when invert_match is omitted, rather than skipping the check
					invertMatch := false
					if step.InvertMatch != "" {
						invertMatch, err = strconv.ParseBool(step.InvertMatch)
						if err != nil {
							if *debug {
								fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error parsing InvertMatch: %s", err)))
							}
							signatureMatched = false
							break
						}
					}
					if !isResponseMatch(response, step.OutputMatchType, step.Output, invertMatch) {
						signatureMatched = false
						break
					}
					if end.IsZero() {
						end = time.Now()
					}
					elapsed[i] = end.Sub(start)
					if hasTimingConstraint(step) {
						if *verbose {
							fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Verbose] Signature '%s' step %d on %s:%d answered in %d ms", signature.Name, i+1, host, port, elapsed[i].Milliseconds())))
						}
						if !isTimingMatch(step, elapsed, i) {
							signatureMatched = false
							break
						}
					}
				}

				if signatureMatched {
					result := DetectionResult{
						Host:          host,
						Port:          port,
						IsHoneypot:    true,
						HoneypotType:  signature.Name,
						Confidence:    signature.Confidence,
						Comment:       signature.Comment,
						DetectionTime: detectionTime,
						ShodanInfo:    shodanInfo,
					}
					results = append(results, result)
				}
			}
		}

		if ps != nil && *verbose {
			fmt.Println(color.Ize(color.White, fmt.Sprintf("[Verbose] %s:%d: %d probes sent (%d in signature order), %d signatures answered from earlier probes, %d skipped (silent=%t, unreachable=%t)", host, port, ps.Sent, ps.Probes, ps.Reused, ps.Skipped, ps.silent, ps.unreachable)))
		}

		if len(results) == 0 {
			results = append(results, DetectionResult{
				Host:          host,
				Port:          port,
				IsHoneypot:    false,
				DetectionTime: detectionTime,
				ShodanInfo:    shodanInfo,
			})
		}
	}
	return results
}

func isResponseMatch(response, matchType, matchPattern string, invertMatch bool) bool {
	trimmedResponse := strings.TrimSpace(response)

	if *debug {
		fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Debug] Trimmed Response: %s", trimmedResponse)))
		fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Debug] Match Type: %s", matchType)))
		fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Debug] Expected Output Pattern: %s", matchPattern)))
	}

	match := false
	switch matchType {
	case "string":
		match = strings.Contains(trimmedResponse, matchPattern)
		if *debug {
			fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Debug] Comparing string: Response contains Output? %t", match)))
		}
	case "no-response":
		match = response == "" || response == "<no-response-indicator>"
	case "hex":
		hexResponse := hex.EncodeToString([]byte(trimmedResponse))
		match = strings.Contains(hexResponse, matchPattern)
	case "not-equals":
		match = response != matchPattern
	case "regex":
		var err error
		match, err = regexp.MatchString(matchPattern, trimmedResponse)
		if err != nil {
			if *debug {
				fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Regex match error: %s", err)))
			}
			match = false
		}
		if *debug {
			fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Debug] Regex match result: %t", match)))
		}
	default:
		if *debug {
			fmt.Println(color.Ize(color.Red, "[Debug] Unknown match type"))
		}
		match = false
	}

	if invertMatch {
		if *debug {
			fmt.Println(color.Ize(color.Yellow, "[Debug] Inverting match as inverMatch set on rule"))
		}
		return !match
	}
	return match
}
