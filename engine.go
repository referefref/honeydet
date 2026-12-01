package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TwiN/go-color"
)

// readIdleGap is how long a reply may pause between packets before it is treated as complete
const readIdleGap = 300 * time.Millisecond

// defaultReadCapExtra is added to the first-byte timeout to give the default overall read cap
const defaultReadCapExtra = 10 * time.Second

// engineLimits holds the time limits for one raw TCP/UDP scan
type engineLimits struct {
	Dial      time.Duration // connect timeout, and the deadline for each write
	FirstByte time.Duration // how long a reply's first byte may take after a step's input is sent
	ReadCap   time.Duration // overall limit for reading one reply, from sending the input
	Idle      time.Duration // pause that ends a reply once some data has arrived
	// SilentProbes is the number of distinct probes a port must leave unanswered (no data,
	// no close) before signatures that need a reply are skipped on it. 0 turns the skip off.
	SilentProbes int
}

// limitsFor builds the limits for a scan with the given -timeout (seconds), applying
// the -first-byte-timeout, -read-cap and -silent-probes flags
func limitsFor(timeout int) engineLimits {
	l := engineLimits{
		Dial:         time.Duration(timeout) * time.Second,
		FirstByte:    time.Duration(timeout) * time.Second,
		Idle:         readIdleGap,
		SilentProbes: *silentProbes,
	}
	if *firstByteTimeout > 0 {
		l.FirstByte = time.Duration(*firstByteTimeout) * time.Second
	}
	if *readCap > 0 {
		l.ReadCap = time.Duration(*readCap) * time.Second
	} else {
		l.ReadCap = l.FirstByte + defaultReadCapExtra
	}
	if l.ReadCap < l.FirstByte {
		l.ReadCap = l.FirstByte
	}
	return l
}

// probeOutcome is what one step's input produced on a fresh connection
type probeOutcome struct {
	Response string
	Elapsed  time.Duration // from sending the input to the first byte (or close, or the end of the read)
	Err      error         // send or read error; a non-nil error fails the step
	Silent   bool          // the read timed out with no data and no close
}

// errReadTimeout is returned when no byte arrived within the first-byte timeout
var errReadTimeout = errors.New("no response within the first-byte timeout")

// portState is shared by all signatures run against one host and port. It lets
// signatures whose first step sends the same input share one probe, and records
// whether the port is unreachable or silent.
type portState struct {
	limits      engineLimits
	cache       map[string]probeOutcome // first-step input -> outcome (inputs without {{rand}} only)
	silentKeys  map[string]bool         // distinct first-step inputs that drew silence
	spoke       bool                    // the port has sent data or closed a connection
	silent      bool                    // the port is treated as silent
	unreachable bool                    // a connect attempt timed out
	needBanner  bool                    // the port's signatures include a banner read
	needHTTP    bool                    // the port's signatures include an HTTP request
	sawBanner   bool                    // the banner read drew silence
	sawHTTP     bool                    // an HTTP request drew silence
	Probes      int                     // first-step probes sent
	Reused      int                     // signatures answered from the cache
	Skipped     int                     // signatures skipped as the port is silent or unreachable
}

func newPortState(limits engineLimits, sigs []HoneypotSignature) *portState {
	ps := &portState{limits: limits, cache: map[string]probeOutcome{}, silentKeys: map[string]bool{}}
	for _, s := range sigs {
		if len(s.Steps) == 0 {
			continue
		}
		if isBannerRead(s.Steps[0]) {
			ps.needBanner = true
		}
		if isHTTPProbe(s.Steps[0]) {
			ps.needHTTP = true
		}
	}
	return ps
}

// probeKey identifies a step's input as sent on the wire. cacheable is false when the
// input holds the {{rand}} token, which differs on every run.
func probeKey(step Step) (key string, cacheable bool) {
	return step.InputType + "\x00" + step.Input, !strings.Contains(step.Input, randPlaceholder)
}

// isBannerRead is a step that sends nothing and reads what the service says first
func isBannerRead(step Step) bool {
	return step.InputType == "hex" && step.Input == ""
}

var httpRequestLine = regexp.MustCompile(`^(GET|POST|HEAD|OPTIONS|PUT|DELETE|PATCH) \S+ HTTP/1`)

func isHTTPProbe(step Step) bool {
	switch step.InputType {
	case "GET", "POST":
		return true
	case "string":
		return httpRequestLine.MatchString(step.Input)
	case "hex":
		b, err := hex.DecodeString(step.Input)
		return err == nil && httpRequestLine.Match(b)
	}
	return false
}

// canMatchEmpty reports whether a step can pass on an empty reply (a closed connection),
// as no-response, not-equals and inverted steps can. Such signatures are never skipped on
// a silent port.
func canMatchEmpty(step Step) bool {
	invert, err := strconv.ParseBool(step.InvertMatch)
	if step.InvertMatch != "" && err != nil {
		return false // the step always fails
	}
	return isResponseMatch("", step.OutputMatchType, step.Output, invert)
}

// record stores a first-step outcome and updates the port's silence evidence
func (ps *portState) record(step Step, out probeOutcome) {
	key, cacheable := probeKey(step)
	ps.Probes++
	if cacheable {
		ps.cache[key] = out
	}
	if !out.Silent {
		// Data, a close or any other error shows the port is not silent
		if out.Err == nil || !isTimeout(out.Err) {
			ps.spoke = true
		}
		return
	}
	ps.silentKeys[key] = true
	if isBannerRead(step) {
		ps.sawBanner = true
	}
	if isHTTPProbe(step) {
		ps.sawHTTP = true
	}
	if ps.limits.SilentProbes > 0 && !ps.spoke && len(ps.silentKeys) >= ps.limits.SilentProbes &&
		(!ps.needBanner || ps.sawBanner) && (!ps.needHTTP || ps.sawHTTP) {
		ps.silent = true
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || errors.Is(err, errReadTimeout)
}

// sendStep writes a step's input with a write deadline of its own
func sendStep(conn net.Conn, step Step, writeTimeout time.Duration) error {
	request, err := encodeStepInput(conn, step)
	if err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	if *debug {
		fmt.Println(color.Ize(color.Yellow, "[Debug] Sending request"))
	}
	_, err = conn.Write(request)
	return err
}

func encodeStepInput(conn net.Conn, step Step) ([]byte, error) {
	if *debug {
		fmt.Println(color.Ize(color.Cyan, fmt.Sprintf("[Debug] Step info: InputType=%s, Input=%s", step.InputType, step.Input)))
	}
	switch step.InputType {
	case "string":
		return []byte(step.Input + "\n"), nil
	case "hex":
		return hex.DecodeString(step.Input)
	case "GET", "POST":
		return []byte(fmt.Sprintf("%s / HTTP/1.1\r\nHost: %s\r\n\r\n", step.Input, conn.RemoteAddr().String())), nil
	}
	return nil, fmt.Errorf("unsupported input type: %s", step.InputType)
}

// readReply reads one reply. It waits up to limits.FirstByte for the first byte, then
// keeps reading until the connection has been idle for limits.Idle, it closes, or
// limits.ReadCap has passed since start (so a server that drips bytes cannot stall the
// probe). It returns the reply, when the first byte (or close) arrived, and whether the
// read was silent (no data and no close before the first-byte timeout).
func readReply(conn net.Conn, start time.Time, limits engineLimits) (string, time.Time, bool, error) {
	var response strings.Builder
	var firstByte time.Time
	capAt := start.Add(limits.ReadCap)
	deadline := start.Add(limits.FirstByte)
	if deadline.After(capAt) {
		deadline = capAt
	}
	conn.SetReadDeadline(deadline)
	buffer := make([]byte, 16048)
	for {
		n, err := conn.Read(buffer)
		if firstByte.IsZero() && (n > 0 || err == io.EOF) {
			firstByte = time.Now()
		}
		if n > 0 {
			response.Write(buffer[:n])
			if *debug {
				fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Debug] Partial Response received: %s", string(buffer[:n]))))
			}
			next := time.Now().Add(limits.Idle)
			if next.After(capAt) {
				next = capAt
			}
			conn.SetReadDeadline(next)
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			if isTimeout(err) && response.Len() > 0 {
				if *debug && !time.Now().Before(capAt) {
					fmt.Println(color.Ize(color.Yellow, "[Debug] Read cap reached, using the reply so far"))
				}
				break
			}
			if *debug {
				fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error reading response: %s", err)))
			}
			if isTimeout(err) {
				return "", firstByte, true, errReadTimeout
			}
			return "", firstByte, false, err
		}
	}
	full := response.String()
	if *debug {
		fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Debug] Full Response received: %s", full)))
	}
	return full, firstByte, false, nil
}

// runStep sends a step's input on conn and reads the reply
func runStep(conn net.Conn, step Step, limits engineLimits) probeOutcome {
	start := time.Now()
	if err := sendStep(conn, step, limits.Dial); err != nil {
		if *debug {
			fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error sending request: %s", err)))
		}
		return probeOutcome{Err: err, Elapsed: time.Since(start)}
	}
	resp, first, silent, err := readReply(conn, start, limits)
	end := first
	if end.IsZero() {
		end = time.Now()
	}
	return probeOutcome{Response: resp, Elapsed: end.Sub(start), Err: err, Silent: silent}
}

// stepPasses checks a step's outcome against its expected output and timing
// constraints; elapsed[idx] must already hold the outcome's elapsed time
func stepPasses(step Step, out probeOutcome, elapsed []time.Duration, idx int) bool {
	if out.Err != nil {
		return false
	}
	invertMatch := false
	if step.InvertMatch != "" {
		var err error
		invertMatch, err = strconv.ParseBool(step.InvertMatch)
		if err != nil {
			if *debug {
				fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Error parsing InvertMatch: %s", err)))
			}
			return false
		}
	}
	if !isResponseMatch(out.Response, step.OutputMatchType, step.Output, invertMatch) {
		return false
	}
	if hasTimingConstraint(step) && !isTimingMatch(step, elapsed, idx) {
		return false
	}
	return true
}

// runRawSignature runs one signature over raw TCP or UDP, using and filling the port's
// probe cache. It reports whether the signature matched.
func runRawSignature(ps *portState, host string, port int, proto string, sig HoneypotSignature) bool {
	if ps.unreachable {
		ps.Skipped++
		return false
	}
	randToken := newRandToken()
	steps := make([]Step, len(sig.Steps))
	for i, s := range sig.Steps {
		steps[i] = applyRandToken(s, randToken)
	}
	elapsed := make([]time.Duration, len(steps))
	first := sig.Steps[0]
	key, cacheable := probeKey(first)

	cached := false
	if cacheable {
		if out, ok := ps.cache[key]; ok {
			cached = true
			elapsed[0] = out.Elapsed
			if !stepPasses(steps[0], out, elapsed, 0) {
				ps.Reused++
				return false
			}
			if len(steps) == 1 {
				ps.Reused++
				return true
			}
			// A multi-step signature whose first step would pass runs on its own connection
		}
	}
	if !cached && ps.silent && !canMatchEmpty(steps[0]) {
		if *verbose {
			fmt.Println(color.Ize(color.Yellow, fmt.Sprintf("[Verbose] Skipping signature '%s' on %s:%d: the port has not answered %d probes", sig.Name, host, port, len(ps.silentKeys))))
		}
		ps.Skipped++
		return false
	}

	conn, err := dialLimited(host, port, proto, ps.limits.Dial)
	if err != nil {
		if *debug {
			fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Unable to connect to host %s:%d: %s", host, port, err)))
		}
		if isTimeout(err) && ps.limits.SilentProbes > 0 {
			ps.unreachable = true
		}
		return false
	}
	defer func() { conn.Close() }()

	for i, step := range steps {
		if step.Reconnect && i > 0 {
			conn.Close()
			conn, err = dialLimited(host, port, proto, ps.limits.Dial)
			if err != nil {
				if *debug {
					fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Unable to reconnect to host %s:%d: %s", host, port, err)))
				}
				return false
			}
		}
		out := runStep(conn, step, ps.limits)
		if i == 0 {
			ps.record(first, out)
		}
		elapsed[i] = out.Elapsed
		if hasTimingConstraint(step) && *verbose && out.Err == nil {
			fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Verbose] Signature '%s' step %d on %s:%d answered in %d ms", sig.Name, i+1, host, port, elapsed[i].Milliseconds())))
		}
		if !stepPasses(step, out, elapsed, i) {
			return false
		}
	}
	return true
}

func dialLimited(host string, port int, proto string, timeout time.Duration) (net.Conn, error) {
	if *verbose {
		fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Verbose] Attempting to connect to %s:%d over %s with timeout %s", host, port, proto, timeout)))
	}
	switch proto {
	case "tcp", "udp":
		return net.DialTimeout(proto, net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	}
	return nil, fmt.Errorf("unsupported protocol: %s", proto)
}

// portSignatures returns the signatures detectHoneypot runs against a port
func portSignatures(sigs []HoneypotSignature, port int, bypassPortCheck bool) []HoneypotSignature {
	var out []HoneypotSignature
	for _, s := range sigs {
		if !bypassPortCheck && !isPortMatch(port, s.Port) {
			continue
		}
		if (s.Port == "161" && port != 161) || (s.Port == "502" && port != 502) {
			continue
		}
		out = append(out, s)
	}
	return out
}
