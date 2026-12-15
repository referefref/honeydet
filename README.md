[![Active Development](https://img.shields.io/badge/Maintenance%20Level-Actively%20Developed-brightgreen.svg)](https://gist.github.com/cheerfulstoic/d107229326a01ff0f333a1d3476e068d)
[![contributions welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg?style=flat)](https://github.com/dwyl/esta/issues)
![GitHub commits since latest release](https://img.shields.io/github/commits-since/referefref/honeydet/latest)
[![Docker Pulls](https://img.shields.io/docker/pulls/referefrefref/honeydet)](https://hub.docker.com/r/referefrefref/honeydet)

# honeydet Go Honeypot Detector
![Go](https://img.shields.io/badge/go-%2300ADD8.svg?style=for-the-badge&logo=go&logoColor=white)![HTML5](https://img.shields.io/badge/html5-%23E34F26.svg?style=for-the-badge&logo=html5&logoColor=white)![JavaScript](https://img.shields.io/badge/javascript-%23323330.svg?style=for-the-badge&logo=javascript&logoColor=%23F7DF1E)![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white)
![image](https://github.com/referefref/honeydet/assets/56499429/563eacf3-8b3b-42d5-962a-bfc2e42f420f)

### What does honeydet do?

honeydet is a signature based, multi-step, high interaction, multi-threaded honeypot detection tool written in Golang.
It can detect honeypots based upon the premise that, given a set of specifically crafted requests they will generate a unique and identifying response.
It can be run either as a web server, a command line tool, or as a web API.
Signatures support multi-step, hex, string and regex detection on TCP and UDP.
Features a SQL backend for persistent scans which can be managed through the web interface.
Shodan API integration for non-private IPs, automatically adds shodan host information when the flag is set (currently CLI only)

### What's new in 1.9.2
- **Modbus signatures on port 502 no longer crash the scan.** A signature on port 502 whose input is read as a register address now uses the Modbus connection opened for the port. Before this fix, such a signature stopped honeydet with a nil-pointer error. Scans of other ports are unchanged.

### What's new in 1.9.1
- **Scans with SSH credentials keep raw-service signatures on a plain connection.** With `-username` and `-password`, only signatures whose steps are shell commands now run over the authenticated session. Signatures that probe the service itself (hex or empty input, SSH or HTTP protocol text, silent-close checks, reconnects or timing) run on a plain connection, as they do without credentials. Previously they were sent as shell commands, which let several silent-close and text-reply signatures match genuine OpenSSH, and kept SSH-level checks such as key exchange tests from running when logged in. A signature can set `ssh_exec: true` or `false` to override the decision.

### What's new in 1.9.0
- **Authenticated SSH steps for shells that keep the session open.** Two optional step fields, for signatures run with `-username` and `-password`: `close_stdin: true` closes the exec channel's input (sends EOF) after the command, for shells that wait for input until it closes, and `read_wait_ms` sets how long to wait for the command's output (default 10000). A step that sets either one keeps whatever output arrived by the deadline instead of discarding it, so LLM-driven shells that answer but never close the channel can be matched. Steps without these fields behave exactly as before.

### What's new in 1.8.0
- **Signatures run in parallel within a port.** `-sig-workers N` (default 8) runs a port's signatures through a pool of N workers, so a full scan (`-b`) or a large signature set on one port finishes several times faster. `-sig-workers 1` runs them one at a time, as before. No more than N connections are ever open to one host and port at once, and with `-threads` scanning several ports, each port gets its own pool.
- **Same results as a sequential scan.** A first-step input shared by several signatures is still sent once per port, even when the workers reach it at the same moment (the others wait for its reply); inputs containing `{{rand}}` are never shared. Results are committed in signature order, so the silent and filtered port rules make the same decisions as a sequential scan, and reports list each port's detections in signature order and hosts and ports in the order given, whatever order the work finishes in.
- The web API's `/scan` and `/testSignature` take a `sigWorkers` parameter (default: the `-sig-workers` value), and the web interface has a matching field under Advanced options.

### What's new in 1.7.0
- **Much faster full scans.** Signatures whose first step sends the same input share one probe per port: single-step signatures reuse its reply, and multi-step signatures whose first step would fail on it are not run (a multi-step signature whose first step would pass still runs on its own connection). Inputs containing `{{rand}}` are never shared.
- **Silent and filtered ports are no longer scanned for hours.** A port whose connect times out is skipped. A port that has answered nothing (no data, no close) to `-silent-probes` distinct probes, including a banner read and an HTTP request when its signatures use them, is treated as silent: signatures that need a reply are skipped, while signatures that can match a closed connection (`no-response`, `not-equals`, inverted steps) still run. `-silent-probes 0` runs every signature, as before.
- **New read limits.** `-first-byte-timeout` sets how long a reply's first byte may take (default: `-timeout`), and `-read-cap` caps the whole read of one reply (default: first-byte timeout + 10 s), so servers that drip bytes cannot stall a probe. Every write now has its own deadline instead of the one set at connect time.
- Verbose mode (`-v`) prints, per port, the probes sent, the signatures answered from earlier probes and those skipped.

### What's new in 1.6.1
- Each signature's connection is closed as soon as the signature finishes, so servers that handle one connection at a time answer every signature instead of only the first.

### What's new in 1.6.0
- Response-timing matching in signature steps: `min_response_ms`, `max_response_ms`, `faster_than_step` with `speedup_factor`, `reconnect` for a new connection, and a `{{rand}}` token shared by a signature's steps (see Signature format).
- Galah cache-timing signature (id 369): a new random path is slow while the model writes it, and the repeat is served from the cache.
- Signatures for many more honeypots since 1.5.0, 687 in total.

### What's new in 1.5.0
- Licence changed to GPL-3.0.
- Standard file locations: signatures, config and scan history are found in the user and system directories (see Files), with new -config and -db flags.
- The web interface is built into the binary, so -w works from any directory.
- 72 new signatures for web and Redis honeypots (ids 200-296), 204 in total.

### What's new in 1.4.2
- New OpenCanary signatures (ids 58-66).
- Improved Redis (id 12) and SNMP (id 17) signatures.

### What's new in 1.4.1
- Responses that arrive in more than one packet are now read in full.
- New Dionaea signatures (ids 50-57).

### What's new in 1.4.0
- **New web interface.** A self-contained page (no external libraries or CDNs) built into the binary, so it now works from release downloads.
- Results grouped per host, with the most likely honeypot family, a confidence breakdown, and the probe and reason for each matched signature.
- SSH credentials entered in the web form now reach the scan engine, with an option to generate a random password.
- Signature library: search, filters, YAML view and a per-signature test against a host (new `/signatures` and `/testSignature` endpoints).
- Scan history with view, re-run and delete; JSON and CSV export; light and dark themes; works at phone width.
- Ports where the SSH login is refused are reported as "SSH login refused" instead of being dropped from the results.

### What's new in 1.3.0
- **No more false positives from errors.** SSH, SNMP and Modbus steps that errored (including any command that exited non-zero, such as "command not found") were treated as matches. Against a genuine OpenSSH server the previous build reported 37 honeypot types; it now reports none.
- **Reliable SSH command signatures.** Commands run over a raw session channel with a fresh connection per signature, so output is captured from servers such as Cowrie that close the channel before acknowledging the exec request.
- **`invert_match` defaults to `false`** when omitted, rather than silently skipping the check.
- **SNMP and Modbus signatures only run on 161 and 502**, and the generic SNMP signature now checks for a non-numeric sysUpTime.
- **New Cowrie 3.x signatures** (ids 43-49). Id 8 no longer matches Cowrie 3.1.3.
- **Pure-Go SQLite** (modernc.org/sqlite): every release binary now has a working scan database, with no CGO required.
- **IPv6 targets** now work (host:port addresses were built with "%s:%d").
- Built with Go 1.26 and all dependencies updated to current releases (golang.org/x/crypto 0.58.0, gosnmp 1.45, modbus 1.6.4, go.yaml.in/yaml/v3 replacing the deprecated gopkg.in/yaml.v2). Requires Go 1.26+ to build.

### Signatures
The signature list is growing as I run through different methods of fuzzing, reverse engineering and comparing real protocols and servers to their emulated counterparts. I continue to add features to the signature format as required, and will extend the applications support of protocols using additional libraries as needed for things like DICOM and Modbus.

### Web Interface Features
- Run `honeydet -webserver` and browse to http://localhost:8888/ (the interface is built into the binary)
- Multi-threaded scans of single hosts, ranges, CIDR blocks and lists, across single ports, ranges or lists, with presets for common services
- SSH credentials for authenticated signatures, with an option to generate a random password
- Results grouped per host, showing the most likely honeypot, a confidence breakdown, and the probe and reason for each matched signature
- Signature library with search, filters, the YAML for each signature, and a test against any host
- Scan history with view, re-run and delete; JSON and CSV export; light and dark themes; works on mobile

### Wish-list/To-do
* ~~Docker image and docker-compose file for simple installation~~
* SSL
* JA4+, HASSH, and other fingerprinting support
* Add shodan flag to frontend
* PDF Reports
* Active port detection (without requiring root), and passive port detection using Shodan API in place of specific ports or ranges

### Web Interface
Scan results: Cowrie detected by its authenticated SSH signatures, with genuine servers reported as login refused.

![honeydet web interface showing scan results](docs/screenshots/web-ui-scan-results.png)

Signature library: each signature's definition, tested against a honeypot (match) and a genuine server (no match).

![honeydet signature library with a signature test](docs/screenshots/web-ui-signature-library.png)

Light theme:

![honeydet web interface in the light theme](docs/screenshots/web-ui-light-theme.png)

### Installation

#### Download a release
Pre-built binaries for Linux, macOS and Windows (amd64, arm64, 386) are on the [releases page](https://github.com/referefref/honeydet/releases).

#### Build from source
Requires Go 1.26 or later. No C compiler is needed.
```bash
git clone https://github.com/referefref/honeydet.git
cd honeydet
go build
```

#### Use docker compose
```bash
# Scan history is kept in ./data/scans.db next to the compose file
git clone https://github.com/referefref/honeydet.git
cd honeydet
docker compose up
```

### Files

An explicit flag always wins. Otherwise honeydet uses the first file it finds, so it works from a source checkout and when installed system-wide:

| File | Flag | Search order |
|---|---|---|
| Signatures | `-signatures` | `./signatures.yaml`, `~/.config/honeydet/signatures.yaml`, next to the honeydet binary, `/usr/local/share/honeydet/signatures.yaml`, `/usr/share/honeydet/signatures.yaml` |
| Shodan configuration | `-config` | `./config.yaml`, `~/.config/honeydet/config.yaml`, `/etc/honeydet/config.yaml` |
| Scan history database | `-db` | `$XDG_DATA_HOME/honeydet/scans.db`, else `~/.local/share/honeydet/scans.db` (created on first run) |

The web interface (page, styles, script and logo) is built into the binary.

### Command line options
```
  -H string
    	Short form of -hostfile
  -P string
    	Short form of -proto (default "tcp")
  -T int
    	Short form of -timeout (default 5)
  -b	Short form of -bypassPortCheck
  -bypassPortCheck
    	Bypass port match checking and run all signatures against all ports
  -c	Short form of -checkPing
  -checkPing
    	Check if the host responds to ping before scanning
  -d int
    	Short form of -delay
  -debug
    	Enable extra verbose (debug) output
  -delay int
    	Delay in milliseconds between requests to a single host
  -first-byte-timeout int
    	Seconds to wait for the first byte of each reply (default: the -timeout value)
  -h string
    	Short form of -host
  -host string
    	Single host or range of hosts to scan (i.e. 1.1.1.1, 10.1.1.1/24, 1.2.37.10.20-1.2.37.10.30)
  -hostfile string
    	File containing a list of hosts to scan
  -o string
    	Short form of -output
  -output string
    	Output file for the report (default is stdout)
  -p string
    	Short form of -port (default "22")
  -password string
    	Password for authentication
  -port string
    	Target port(s) to scan, single (22), range (22-80), or list (22,80,443) (default "22")
  -proto string
    	Protocol (tcp or udp) (default "tcp")
  -pw string
    	Short form of -password
  -r string
    	Short form of -report (default "none")
  -read-cap int
    	Overall seconds allowed for reading one reply, so slow-drip servers cannot stall a probe (default: first-byte timeout + 10)
  -report string
    	Type of report to generate (none, json, csv) (default "none")
  -config string
    	Configuration file with the Shodan API key (default: first config.yaml found, see Files)
  -db string
    	SQLite database for scan history (default: ~/.local/share/honeydet/scans.db)
  -s string
    	Short form of -signatures
  -shodan
    	Enable Shodan API enrichment
  -signatures string
    	File with signatures (default: first signatures.yaml found, see Files)
  -sig-workers int
    	Signatures run in parallel against each host and port, and the most connections open to it at once (1 runs them one at a time) (default 8)
  -silent-probes int
    	Distinct probes a port must leave unanswered before signatures that need a reply are skipped on it (0 runs every signature) (default 3)
  -t int
    	Short form of -threads (default 1)
  -threads int
    	Number of concurrent threads (default 1)
  -timeout int
    	Connection timeout in seconds (default 5)
  -u string
    	Short form of -username
  -username string
    	Username for authentication
  -v	Short form of -verbose
  -verbose
    	Enable verbose output
  -vv
    	Enable extra verbose (debug) output
  -w	Short form of -webserver
  -webserver
    	Run as a web server on port 8888
```
### Examples
* Scan a single host on port 2822 in verbose mode:
```
./honeydet -host 192.168.1.1 -port 2822 -verbose
```
* Scan a range of hosts in debug (extra verbose) mode:
```
./honeydet -host 192.168.1.1-192.168.1.30 -vv
```
* Scan hosts from a file with 100 threads checking for a ping before scanning, with a 5 second timeout, append shodan API information, and create a json report as report.json
```
./honeydet -hostfile hosts.txt -t 100 -T 5 -c -r json -o report.json -shodan
```
* Run in verbose webserver mode to expose an API endpoint:
```
./honeydet -webserver -verbose
curl 'http://localhost:8888/scan?host=10.1.1.1/24&report=json&port=3389&sigWorkers=8'
```

### Scan speed and time limits
Each signature normally opens its own connection, so a full scan (`-b`, or every signature on one port) sends well over a thousand probes per port. To keep this fast without changing results, honeydet:
- runs a port's signatures in parallel through `-sig-workers` workers (default 8), never with more than that many connections open to the port at once. `-threads` sets how many host and port pairs are scanned at once, so a scan may hold up to threads x sig-workers connections in all. Lower `-sig-workers` (or use 1) for fragile or rate-limited targets. Keep it at 10 or below against OpenSSH, whose default `MaxStartups 10:30:100` drops unauthenticated connections beyond 10;
- sends each distinct first-step input once per port and reuses the reply for every signature with that first step and no further steps (and for ruling out multi-step signatures whose first step would fail on it);
- skips the rest of a port once a connect attempt has timed out (a filtered port);
- treats a port as silent once it has answered nothing to `-silent-probes` (default 3) distinct probes, including a banner read and an HTTP request if its signatures use them, and has never sent data or closed a connection. Signatures that need a reply are then skipped; those that can match a closed connection still run.

Time limits for each probe:
- `-timeout` (default 5 s): connect timeout and the deadline for each write.
- `-first-byte-timeout` (default: `-timeout`): wait for the first byte of a reply. A step with no data and no close within this time fails.
- After the first byte, the read continues until the connection has been idle for 300 ms or closes, but never beyond `-read-cap` (default: first-byte timeout + 10 s) from sending the input.

Signatures that depend on a slow first response need the first-byte timeout above that delay, for example the Nepenthes tarpit signatures 2693, 2695 and 2697 need `-timeout 35`. Use `-silent-probes 0` to run every signature on every port (the behaviour before 1.7.0).

Parallel workers do not change which signatures match: results are committed in signature order, so a port is marked silent or filtered at the same point as in a sequential scan. While a port looks silent, new probes wait until the signatures already in flight have been committed, so a silent port does not draw an extra wave of probes. Timing signatures (`min_response_ms` and the like) measure each reply on its own connection; if a slow target answers more slowly under parallel load, use `-sig-workers 1` for those ports.

## How to write a signature
Any contibutions to the signatures and detection logic are welcomed and will be integrated with proof, just submit the yaml as a PR.
Unique signature id's will be allocated upon collation of submitted signatures. If there's enough interest, i'll add author and reference url fields to the signature.

Add a new section to signatures.yaml or create a new signature yaml file with the following format
```yaml
signatures:
  - name: "signature name"
    id: 1337
    port: 22
    proto: tcp
    steps:
      - input_type: string
        input: "input string or hex value"
        output_match_type: regex
        output: "output match string, hex value or regex expression"
        invert_match: false
      - input_type: string
        input: "second step input"
        output_match_type: string
        output: "output match string for step 2"
        invert_match: false
    confidence: "High"
    comment: "Comment explaining the signature and its detection mechanism"
```

**Fields**
- `input_type`: `string` (a newline is appended) or `hex` (raw bytes). `GET`/`POST` send a request for `/`.
- `output_match_type`: `string` (contains), `hex` (hex of the response contains), `regex` (Go RE2 syntax, matched against the trimmed response), `no-response` or `not-equals`.
- `invert_match`: optional, defaults to `false`. Set `true` to match when the pattern is absent.
- `reconnect`: optional, defaults to `false`. Set `true` to open a new TCP connection before this step (otherwise all steps share one connection).
- `min_response_ms`, `max_response_ms`: optional. The step's response time (from sending its input to the first byte of the reply, or to the connection closing) must be at least / at most this many milliseconds.
- `faster_than_step`, `speedup_factor`: optional. The step must answer at least `speedup_factor` times faster than the earlier step numbered `faster_than_step` (1-based; the factor defaults to 1).
- `ssh_exec`: optional, signature level. `true` runs the signature's steps as shell commands over an authenticated SSH session, `false` runs them on a plain connection; when unset honeydet decides from the steps.
- `close_stdin`, `read_wait_ms`: optional, authenticated SSH steps only. `close_stdin: true` sends EOF on the exec channel after the command; `read_wait_ms` is how long to wait for its output (default 10000). Setting either keeps output received before the deadline even if the channel is still open.
- `{{rand}}` in `input` or `output` is replaced by a random 16-character hex token, new for each signature run and the same in all of that run's steps.
- All steps must match for the signature to match. Quote values containing `: ` or a leading special character, otherwise the YAML will not parse and no signatures load.

**Authenticated SSH signatures**

When `-username` and `-password` are supplied and the port presents an SSH banner, each step's `input` is run as a command over an authenticated SSH session, and the output (stdout and stderr) is matched. Each signature gets a fresh connection. Example from the Cowrie set:
```yaml
  - name: cowrie-no-pid-expansion
    id: 43
    port: 22
    proto: tcp
    steps:
      - input_type: string
        input: "echo $$"
        output_match_type: regex
        output: '^\$\$$'
        invert_match: false
    confidence: High
    comment: "Cowrie's shell does not expand $$; a real shell prints its PID."
```
Many SSH honeypots accept any password, so `-u root -pw <random>` is itself a useful test: a genuine server rejects it. Without credentials, steps are sent over a raw TCP connection.

**SNMP and Modbus**

Port 161 steps are sent as SNMP GET requests (the `input` is an OID) and port 502 steps as Modbus requests. Signatures for these ports only run on them, even with `-bypassPortCheck`.

**Timing signatures**

Some honeypots generate content on demand and cache it, so a new request is slow and an identical repeat is near-instant, while a genuine server answers both quickly. Timing fields express this. Example (Galah, which asks a language model for each new URL):
```yaml
    steps:
      - input_type: string
        input: "GET /hd-{{rand}}.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r"
        output_match_type: regex
        output: "(?s).*"
        min_response_ms: 1000
      - input_type: string
        input: "GET /hd-{{rand}}.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r"
        reconnect: true
        output_match_type: regex
        output: '^HTTP/1\.1 200 OK'
        faster_than_step: 1
        speedup_factor: 10
```
Raise `-timeout` (or `-first-byte-timeout`) above the slowest expected first response (each step's read waits up to the first-byte timeout).

**Testing a signature**

Before submitting, run it against the honeypot (it should match) and against a genuine instance of the same service (it should not), and include both outputs as proof with the PR.

## Licence

honeydet is free software, released under the GNU General Public License version 3 (see [LICENSE](LICENSE)). Releases up to and including 1.4.2 were published under CC BY-NC-SA 4.0.
