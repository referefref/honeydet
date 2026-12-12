package main

import (
	"bytes"
	"embed"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/TwiN/go-color"
	"github.com/tomsteele/go-shodan"
	"go.yaml.in/yaml/v3"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	host             = flag.String("host", "", "Single host or range of hosts to scan (i.e. 1.1.1.1, 10.1.1.1/24, 1.2.37.10.20-1.2.37.10.30)")
	hostShort        = flag.String("h", "", "Short form of -host")
	hostFile         = flag.String("hostfile", "", "File containing a list of hosts to scan")
	hostFileShort    = flag.String("H", "", "Short form of -hostfile")
	port             = flag.String("port", "22", "Target port(s) to scan, single (22), range (22-80), or list (22,80,443)")
	portShort        = flag.String("p", "22", "Short form of -port")
	bypassPortCheck  = flag.Bool("bypassPortCheck", false, "Bypass port match checking and run all signatures against all ports")
	bypassShort      = flag.Bool("b", false, "Short form of -bypassPortCheck")
	proto            = flag.String("proto", "tcp", "Protocol (tcp or udp)")
	protoShort       = flag.String("P", "tcp", "Short form of -proto")
	username         = flag.String("username", "", "Username for authentication")
	usernameShort    = flag.String("u", "", "Short form of -username")
	password         = flag.String("password", "", "Password for authentication")
	passwordShort    = flag.String("pw", "", "Short form of -password")
	signatureFile    = flag.String("signatures", "", "File with signatures (default: first signatures.yaml found, see FILES below)")
	signatureShort   = flag.String("s", "", "Short form of -signatures")
	verbose          = flag.Bool("verbose", false, "Enable verbose output")
	verboseShort     = flag.Bool("v", false, "Short form of -verbose")
	debug            = flag.Bool("debug", false, "Enable extra verbose (debug) output")
	debugShort       = flag.Bool("vv", false, "Enable extra verbose (debug) output")
	delay            = flag.Int("delay", 0, "Delay in milliseconds between requests to a single host")
	delayShort       = flag.Int("d", 0, "Short form of -delay")
	threads          = flag.Int("threads", 1, "Number of concurrent threads")
	threadsShort     = flag.Int("t", 1, "Short form of -threads")
	reportType       = flag.String("report", "none", "Type of report to generate (none, json, csv)")
	reportShort      = flag.String("r", "none", "Short form of -report")
	timeout          = flag.Int("timeout", 5, "Connection timeout in seconds")
	timeoutShort     = flag.Int("T", 5, "Short form of -timeout")
	checkPing        = flag.Bool("checkPing", false, "Check if the host responds to ping before scanning")
	checkPingShort   = flag.Bool("c", false, "Short form of -checkPing")
	output           = flag.String("output", "", "Output file for the report (default is stdout)")
	outputShort      = flag.String("o", "", "Short form of -output")
	webserver        = flag.Bool("webserver", false, "Run as a web server on port 8888")
	webserverShort   = flag.Bool("w", false, "Short form of -webserver")
	useShodan        = flag.Bool("shodan", false, "Enable Shodan API enrichment")
	configFile       = flag.String("config", "", "Configuration file with the Shodan API key (default: first config.yaml found, see FILES below)")
	databaseFile     = flag.String("db", "", "SQLite database for scan history (default: ~/.local/share/honeydet/scans.db)")
	firstByteTimeout = flag.Int("first-byte-timeout", 0, "Seconds to wait for the first byte of each reply (default: the -timeout value)")
	readCap          = flag.Int("read-cap", 0, "Overall seconds allowed for reading one reply, so slow-drip servers cannot stall a probe (default: first-byte timeout + 10)")
	silentProbes     = flag.Int("silent-probes", 3, "Distinct probes a port must leave unanswered before signatures that need a reply are skipped on it (0 runs every signature)")
	sigWorkers       = flag.Int("sig-workers", 8, "Signatures run in parallel against each host and port, and the most connections open to it at once (1 runs them one at a time)")
	shodanClient     *shodan.Client
)

type Config struct {
	ShodanAPIKey string `yaml:"shodan_api_key"`
}

type HoneypotSignature struct {
	ID         string `yaml:"id"`
	Name       string `yaml:"name"`
	Port       string `yaml:"port"`
	Proto      string `yaml:"proto"`
	Steps      []Step `yaml:"steps"`
	Confidence string `yaml:"confidence"`
	Comment    string `yaml:"comment"`
	// Optional: "true" or "false" to say whether the signature's steps are shell commands for an
	// authenticated SSH session (-u/-pw). Unset: decided from the steps (see isSSHExecSignature)
	SSHExec string `yaml:"ssh_exec"`
}

type Step struct {
	InputType       string `yaml:"input_type"`
	Input           string `yaml:"input"`
	OutputMatchType string `yaml:"output_match_type"`
	Output          string `yaml:"output"`
	InvertMatch     string `yaml:"invert_match"`
	// Optional: open a new connection before this step (raw TCP only)
	Reconnect bool `yaml:"reconnect"`
	// Optional timing constraints, measured from sending the step's input to the first byte of its response
	MinResponseMs  int     `yaml:"min_response_ms"`
	MaxResponseMs  int     `yaml:"max_response_ms"`
	FasterThanStep int     `yaml:"faster_than_step"`
	SpeedupFactor  float64 `yaml:"speedup_factor"`
	// Optional, SSH only: close the exec channel's stdin (send EOF) after the command, for
	// shells that wait for input until stdin closes
	CloseStdin bool `yaml:"close_stdin"`
	// Optional, SSH only: milliseconds to wait for exec output (default 10000)
	ReadWaitMs int `yaml:"read_wait_ms"`
}

type Signatures struct {
	Signatures []HoneypotSignature `yaml:"signatures"`
}

type DetectionResult struct {
	Host          string
	Port          int
	IsHoneypot    bool
	HoneypotType  string
	Confidence    string
	Comment       string
	DetectionTime time.Time
	ShodanInfo    *shodan.Host
}

type Scan struct {
	ScanID     int64
	StartTime  time.Time
	EndTime    time.Time
	Parameters string
}

//go:embed index.html
var indexHTML []byte

//go:embed assets
var assetsFS embed.FS

func enhancedHelpOutput() {
	logo()
	fmt.Fprintf(flag.CommandLine.Output(), "Usage of %s:\n", os.Args[0])
	flag.PrintDefaults()
	fmt.Println("\nExamples:")
	fmt.Println(color.Ize(color.White, "  Scan a single host on port 2822 in verbose mode: ./honeydet -host 1.2.378.1.1 -port 2822 -verbose"))
	fmt.Println(color.Ize(color.White, "  Scan hosts from a file with 100 threads checking for a ping before scanning, with a 5 second timeout, and create a json report as report.json: ./honeydet -hostfile hosts.txt -threads 100 -timeout 5 -checkping -report json -output report.json"))
	fmt.Println(color.Ize(color.White, "  Run in webserver mode to expose an API endpoint: ./honeydet -webserveri -vv"))
	fmt.Println(color.Ize(color.Blue, "                         curl 'http://localhost:8888/scan?host=1.2.378.1.1/24'"))
	fmt.Println(color.Ize(color.Blue, "                         interface 'http://localhost:8888/'"))
	fmt.Println("\nFILES (an explicit flag always wins; otherwise the first file found is used):")
	fmt.Println("  Signatures: " + strings.Join(signatureSearchPaths(), ", "))
	fmt.Println("  Config:     " + strings.Join(configSearchPaths(), ", "))
	fmt.Println("  Database:   $XDG_DATA_HOME/honeydet/scans.db or ~/.local/share/honeydet/scans.db")
}

func logo() {
	fmt.Println(color.Ize(color.Yellow, `                                                        ~+
                                                        I7
  ,                                                   ~II7II,
 ?I  II                          jamesbrine.com.au    =?II,
 +I: 7?                                                 ?I,
 ~I= I+   ~II   +I7II~          ~I:  :7+    7I          ?I,
 :I? I=   IIII  II?,II    ?III= ~I=  II~    7I    ?III= ?I,
 :III7I  ~III7  ?I, +I:  ?I= ?I::I? ,II     I7   ?I= ?I:?I,
:III:I~  +I?:I: +I: ~I: :I?  ~II II ?I7 ~II77I  :I?  ~II?I,
 ,II:I=  +I~ 7I +I~ ~I: ?I,~7I?  II:III~I? ,7I, ?I,~7I? ?I,
  II I=  II~ II =I~ =7: IIIII    ~IIII=?I,  ~7: IIIII   ?I,
  II I=  II, II,=I+ +I::III  ~7   7III:II   ,I~:III  ~7 ?I,
  II I+ =I+  =I:~I+ ?7,II=   ,I+  :~II,?I   ,7+II=   ,I+?I,
  II I? ?I:  ,I~~I+ II 7I:    I7    7I ?I:   II7I:    I7?I,
  II II II,   I=:I= II ~I~    II    II ~I=   7I~I~    II?I,
  II II I7    I+:I= I7 :I+    II   ,I?  I?   7I:I+    II+7:
 ,II II II    I+:I= I7  II    II   :I=  II,  7I II    II+I:
 ,I? ?I,I7    I=:I= I7  ?I,   II   =I~  ~I?  II ?I,   II+I:
 ,II +I:I7,  ?I:~I= I7  ,I?   I7   =I,   II: II ,I?   I7=7~
  I+ :I+=I+  7I =I+ I7   I7~ :I?   +I,    II,II  I7~ :I?=I=
      =, I7III: =I= I7    IIIII    +I,     II7I   IIIII ~I+

      Go Honeypot Detector, Dec 2026, Version 1.9.1
`))
}

func selectFlagValue[T comparable](long, short T, defaultVal T) T {
	if short != defaultVal {
		return short
	}
	return long
}

func readConfig(filePath string) (*Config, error) {
	var config Config
	file, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	err = yaml.Unmarshal(file, &config)
	return &config, err
}

func main() {
	flag.Usage = enhancedHelpOutput
	flag.Parse()

	*host = selectFlagValue(*host, *hostShort, "")
	*hostFile = selectFlagValue(*hostFile, *hostFileShort, "")
	*port = selectFlagValue(*port, *portShort, "22")
	*bypassPortCheck = selectFlagValue(*bypassPortCheck, *bypassShort, false)
	*proto = selectFlagValue(*proto, *protoShort, "tcp")
	*username = selectFlagValue(*username, *usernameShort, "")
	*password = selectFlagValue(*password, *passwordShort, "")
	*signatureFile = selectFlagValue(*signatureFile, *signatureShort, "")
	if *signatureFile == "" {
		*signatureFile = firstExisting(signatureSearchPaths(), "signatures.yaml")
	}
	if *configFile == "" {
		*configFile = firstExisting(configSearchPaths(), "config.yaml")
	}
	if *databaseFile == "" {
		*databaseFile = defaultDatabasePath()
	}
	*verbose = selectFlagValue(*verbose, *verboseShort, false)
	*delay = selectFlagValue(*delay, *delayShort, 0)
	*threads = selectFlagValue(*threads, *threadsShort, 1)
	*reportType = selectFlagValue(*reportType, *reportShort, "none")
	*timeout = selectFlagValue(*timeout, *timeoutShort, 5)
	*checkPing = selectFlagValue(*checkPing, *checkPingShort, false)
	*output = selectFlagValue(*output, *outputShort, "")
	*webserver = selectFlagValue(*webserver, *webserverShort, false)
	*debug = selectFlagValue(*debug, *debugShort, false)
	if *sigWorkers < 1 {
		*sigWorkers = 1
	}

	if *debug && !*verbose {
		*verbose = true
	}

	if *useShodan {
		config, err := readConfig(*configFile)
		if err != nil {
			log.Fatalf("Error reading config: %s", err)
		}

		shodanClient = shodan.New(config.ShodanAPIKey)
	}

	logo()

	var err error
	db, err := initializeDatabase(*databaseFile)
	if err != nil {
		log.Fatalf("Error initializing database: %s", err)
	}
	defer db.Close()

	if len(os.Args) <= 1 {
		flag.Usage()
		return
	}

	if *webserver {
		assets, err := fs.Sub(assetsFS, "assets")
		if err != nil {
			log.Fatalf("Error loading web assets: %s", err)
		}
		http.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(assets))))
		http.HandleFunc("/scan", scanHandler)
		http.HandleFunc("/clearDatabase", clearDatabaseHandler)
		http.HandleFunc("/deleteScan", deleteScanHandler)
		http.HandleFunc("/getScans", func(w http.ResponseWriter, r *http.Request) {
			scans, err := getScans(db)
			if err != nil {
				fmt.Printf("Error retrieving scans: %s\n", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}

			w.Header().Set("Content-Type", "application/json")
			if scans == nil {
				scans = make([]map[string]interface{}, 0)
			}
			json.NewEncoder(w).Encode(scans)
		})
		http.HandleFunc("/signatures", signaturesHandler)
		http.HandleFunc("/testSignature", testSignatureHandler)
		http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Write(indexHTML)
			} else {
				http.NotFound(w, r)
			}
		})

		log.Println("Starting web server on :8888")
		log.Fatal(http.ListenAndServe(":8888", nil))

		return
	}

	var allHosts []string
	var portList []int

	if *host != "" {
		hostInputs := strings.Split(*host, ",")
		for _, hostInput := range hostInputs {
			hosts, err := parseHostInput(hostInput)
			if err != nil {
				log.Fatalf("Error parsing host input: %s", err)
			}
			allHosts = append(allHosts, hosts...)
		}
	} else if *hostFile != "" {
		allHosts, err = readHostsFromFile(*hostFile)
		if err != nil {
			fmt.Printf("Error reading hosts: %s\n", err)
			os.Exit(1)
		}
	} else {
		fmt.Println("Either a single host (-host) or a host file (-hostfile) must be specified.")
		os.Exit(1)
	}

	portList, err = parsePortInput(*port)
	if err != nil {
		fmt.Printf("Error parsing port input: %s\n", err)
		os.Exit(1)
	}

	signatures, err := readSignatures(*signatureFile)
	if err != nil {
		fmt.Printf("Error reading signatures: %s\n", err)
		os.Exit(1)
	}

	var responsiveHostsMutex sync.Mutex
	var responsiveHosts []string
	if *checkPing {
		if *verbose {
			fmt.Println(color.Ize(color.Yellow, "[Debug] Ping check enabled. Starting to ping hosts."))
		}
		var pingWg sync.WaitGroup
		for _, host := range allHosts {
			pingWg.Add(1)
			go func(h string) {
				defer pingWg.Done()
				if *debug {
					fmt.Println(color.Ize(color.Blue, "[Debug] Pinging host: "+h))
				}
				if hostRespondsToPing(h, *timeout) {
					responsiveHostsMutex.Lock()
					responsiveHosts = append(responsiveHosts, h)
					responsiveHostsMutex.Unlock()
					if *debug {
						fmt.Println(color.Ize(color.Green, "\n[Debug] Host "+h+" responds to ping"))
					}
				} else {
					if *debug {
						fmt.Println(color.Ize(color.Yellow, "\n[Debug] No response from host: "+h))
					}
				}
			}(host)
		}
		pingWg.Wait()
		if *verbose {
			fmt.Println(color.Ize(color.Blue, "\n[Verbose] Ping check completed."))
		}
	} else {
		responsiveHosts = allHosts
	}

	responsiveHostsMap := make(map[string]bool)
	for _, host := range responsiveHosts {
		responsiveHostsMap[host] = true
	}

	totalWorkUnits := len(allHosts) * len(portList)

	// Each work unit (host, port) keeps its own slot, so the report lists hosts and ports
	// in input order and each port's detections in signature order, however the threads finish
	unitResults := make([][]DetectionResult, totalWorkUnits)
	var wg sync.WaitGroup
	for i := 0; i < *threads; i++ {
		wg.Add(1)
		go func(threadID int) {
			defer wg.Done()
			for j := threadID; j < totalWorkUnits; j += *threads {
				hostIndex := j / len(portList)
				portIndex := j % len(portList)
				if hostIndex < len(allHosts) {
					host := allHosts[hostIndex]
					port := portList[portIndex]
					if *verbose {
						fmt.Println(color.Ize(color.White, fmt.Sprintf("[Verbose] Processing host: %s on port %d", host, port)))
					}
					if *checkPing && !responsiveHostsMap[host] {
						if *verbose {
							fmt.Printf("[Verbose] Host %s does not respond to ping, skipping\n", host)
						}
						continue
					}
					results := detectHoneypot(host, []int{port}, *proto, signatures, *timeout, *bypassPortCheck, shodanClient, *username, *password, *sigWorkers)
					for _, result := range results {
						if *verbose {
							fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Verbose] Result for host %s on port %d: IsHoneypot=%t, HoneypotType=%s", result.Host, result.Port, result.IsHoneypot, result.HoneypotType)))
						}
					}
					unitResults[j] = results
				}
			}
		}(i)
	}

	wg.Wait()

	var finalResults []DetectionResult
	for _, results := range unitResults {
		finalResults = append(finalResults, results...)
	}

	if *verbose {
		log.Println(color.Ize(color.White, "[Verbose] Final aggregated scan results:"))
		for _, result := range finalResults {
			fmt.Println(color.Ize(color.White, fmt.Sprintf("[Verbose] Host: %s, Port: %d, IsHoneypot: %t, HoneypotType: %s", result.Host, result.Port, result.IsHoneypot, result.HoneypotType)))
			if result.ShodanInfo != nil {
				fmt.Printf("Shodan Info: Org: %s, ISP: %s, Country: %s\n", result.ShodanInfo.Org, result.ShodanInfo.Isp, result.ShodanInfo.CountryName)
			}
		}
	}

	startTime := time.Now()
	scanParameters := fmt.Sprintf("Host: %s, Port: %s, Threads: %d, Protocol: %s, Signature workers: %d", *host, *port, *threads, *proto, *sigWorkers)
	scanID, err := insertScanData(db, startTime, scanParameters)
	if err != nil {
		log.Fatalf("Error inserting scan data: %s", err)
	}

	err = insertScanResults(db, scanID, finalResults)
	if err != nil {
		log.Fatalf("Error inserting scan results: %s", err)
	}

	endTime := time.Now()
	err = updateScanStatus(db, scanID, endTime)
	if err != nil {
		log.Fatalf("Error updating scan status: %s", err)
	}

	var reportData []byte
	if *reportType == "json" {
		reportData, err = json.Marshal(finalResults)
	} else if *reportType == "csv" {
		var b bytes.Buffer
		writer := csv.NewWriter(&b)
		writer.Write([]string{"Host", "Port", "IsHoneypot", "HoneypotType"})
		for _, result := range finalResults {
			record := []string{result.Host, strconv.Itoa(result.Port), fmt.Sprintf("%t", result.IsHoneypot), result.HoneypotType}
			writer.Write(record)
		}
		writer.Flush()
		reportData = b.Bytes()
	}

	if err != nil {
		fmt.Printf("Error generating report: %s\n", err)
		os.Exit(1)
	} else if *output != "" {
		if *verbose {
			fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Verbose] Writing report to file: %s", *output)))
		}
		err = os.WriteFile(*output, reportData, 0644)
		if err != nil {
			fmt.Printf("Error writing to file: %s\n", err)
			os.Exit(1)
		}
	} else {
		fmt.Print(string(reportData))
	}
}
