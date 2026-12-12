package main

import (
	"bufio"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testServer accepts connections on 127.0.0.1 and hands each to handle. It counts connections.
type testServer struct {
	ln    net.Listener
	conns atomic.Int32
}

func startServer(t *testing.T, handle func(net.Conn)) (*testServer, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s, ln.Addr().(*net.TCPAddr).Port
}

func testLimits(silent int) engineLimits {
	return engineLimits{Dial: time.Second, FirstByte: 200 * time.Millisecond, ReadCap: time.Second, Idle: 50 * time.Millisecond, SilentProbes: silent}
}

func sig(name string, steps ...Step) HoneypotSignature {
	return HoneypotSignature{ID: name, Name: name, Port: "1", Proto: "tcp", Steps: steps}
}

func step(input, matchType, output string) Step {
	return Step{InputType: "string", Input: input, OutputMatchType: matchType, Output: output}
}

// runAll runs signatures in order against one port and returns the names that matched
func runAll(ps *portState, port int, sigs []HoneypotSignature) []string {
	var hit []string
	for _, s := range sigs {
		if runRawSignature(ps, "127.0.0.1", port, "tcp", s) {
			hit = append(hit, s.Name)
		}
	}
	return hit
}

func TestProbeKeyAndKinds(t *testing.T) {
	if _, ok := probeKey(Step{InputType: "string", Input: "GET /{{rand}} HTTP/1.1"}); ok {
		t.Error("an input with {{rand}} must not be cacheable")
	}
	a, _ := probeKey(Step{InputType: "string", Input: "00"})
	b, _ := probeKey(Step{InputType: "hex", Input: "00"})
	if a == b {
		t.Error("the same text as string and hex is a different probe")
	}
	if !isBannerRead(Step{InputType: "hex"}) || isBannerRead(Step{InputType: "string"}) {
		t.Error("only an empty hex input is a banner read (an empty string sends a newline)")
	}
	for _, s := range []Step{
		{InputType: "GET", Input: "GET"},
		{InputType: "string", Input: "GET /x HTTP/1.1\r\nHost: a\r\n\r"},
		{InputType: "hex", Input: "48454144202f20485454502f312e300d0a0d0a"},
	} {
		if !isHTTPProbe(s) {
			t.Errorf("%+v should be an HTTP probe", s)
		}
	}
	if isHTTPProbe(Step{InputType: "string", Input: "HELP"}) {
		t.Error("HELP is not an HTTP probe")
	}
}

func TestCanMatchEmpty(t *testing.T) {
	cases := []struct {
		s    Step
		want bool
	}{
		{Step{OutputMatchType: "no-response"}, true},
		{Step{OutputMatchType: "not-equals", Output: "SSH-2.0"}, true},
		{Step{OutputMatchType: "string", Output: "220", InvertMatch: "True"}, true},
		{Step{OutputMatchType: "regex", Output: "^220"}, false},
		{Step{OutputMatchType: "regex", Output: "(?s).*"}, true},
		{Step{OutputMatchType: "hex", Output: "00ff"}, false},
		{Step{OutputMatchType: "no-response", InvertMatch: "maybe"}, false},
	}
	for _, c := range cases {
		if got := canMatchEmpty(c.s); got != c.want {
			t.Errorf("%+v: got %t, want %t", c.s, got, c.want)
		}
	}
}

// A server that answers each line with "echo:<line>" and keeps the connection open
func echoHandler(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		c.Write([]byte("echo:" + strings.TrimSpace(line) + "\n"))
	}
}

func TestSharedFirstProbe(t *testing.T) {
	srv, port := startServer(t, echoHandler)
	sigs := []HoneypotSignature{
		sig("a", step("hi", "regex", "^echo:hi$")),
		sig("b", step("hi", "string", "nope")),
		sig("c", step("hi", "string", "echo")),
		// multi-step, first step passes on the cached reply: runs on its own connection
		sig("d", step("hi", "string", "echo:hi"), step("two", "string", "echo:two")),
		// multi-step, first step fails on the cached reply: no connection at all
		sig("e", step("hi", "string", "nope"), step("two", "string", "echo:two")),
		// {{rand}} inputs are never shared
		sig("f", step("r{{rand}}", "regex", "^echo:r[0-9a-f]{16}$")),
		sig("g", step("r{{rand}}", "regex", "^echo:r[0-9a-f]{16}$")),
	}
	ps := newPortState(testLimits(3), sigs)
	got := strings.Join(runAll(ps, port, sigs), ",")
	if got != "a,c,d,f,g" {
		t.Fatalf("matched %q, want a,c,d,f,g", got)
	}
	if n := srv.conns.Load(); n != 4 {
		t.Errorf("%d connections, want 4 (a, d, f, g)", n)
	}
	if ps.Reused != 3 {
		t.Errorf("%d signatures reused a reply, want 3 (b, c, e)", ps.Reused)
	}
}

func TestSharedProbeKeepsTiming(t *testing.T) {
	_, port := startServer(t, func(c net.Conn) {
		bufio.NewReader(c).ReadString('\n')
		time.Sleep(120 * time.Millisecond)
		c.Write([]byte("slow\n"))
	})
	slow := step("q", "string", "slow")
	slow.MinResponseMs = 100
	fast := step("q", "string", "slow")
	fast.MaxResponseMs = 50
	sigs := []HoneypotSignature{sig("plain", step("q", "string", "slow")), sig("min", slow), sig("max", fast)}
	got := strings.Join(runAll(newPortState(testLimits(3), sigs), port, sigs), ",")
	if got != "plain,min" {
		t.Fatalf("matched %q, want plain,min", got)
	}
}

func silentSigs() []HoneypotSignature {
	return []HoneypotSignature{
		sig("banner", Step{InputType: "hex", Input: "", OutputMatchType: "regex", Output: "^220"}),
		sig("banner2", Step{InputType: "hex", Input: "", OutputMatchType: "regex", Output: "^SSH"}),
		sig("http", step("GET / HTTP/1.1\r\nHost: x\r\n\r", "regex", "^HTTP")),
		sig("p3", step("HELP", "regex", "x")),
		sig("p4", step("QUIT", "regex", "x")),
		sig("p5", step("STAT", "regex", "x")),
		sig("closes", step("BYE", "no-response", "")),
	}
}

func TestSilentPortSkips(t *testing.T) {
	srv, port := startServer(t, func(c net.Conn) {
		// accept and never speak; close on "BYE"
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil || strings.TrimSpace(line) == "BYE" {
				return
			}
		}
	})
	sigs := silentSigs()
	ps := newPortState(testLimits(3), sigs)
	got := runAll(ps, port, sigs)
	if !ps.silent {
		t.Fatal("port should be marked silent")
	}
	if strings.Join(got, ",") != "closes" {
		t.Fatalf("matched %v, want only the no-response signature", got)
	}
	// banner, http, p3 sent; banner2 reused; p4 and p5 skipped; closes still run
	if n := srv.conns.Load(); n != 4 {
		t.Errorf("%d connections, want 4", n)
	}
	if ps.Skipped != 2 || ps.Reused != 1 {
		t.Errorf("skipped %d reused %d, want 2 and 1", ps.Skipped, ps.Reused)
	}
}

func TestSilentSkipOff(t *testing.T) {
	srv, port := startServer(t, func(c net.Conn) { time.Sleep(time.Second) })
	sigs := silentSigs()
	ps := newPortState(testLimits(0), sigs)
	runAll(ps, port, sigs)
	if ps.silent || ps.Skipped != 0 {
		t.Fatal("-silent-probes 0 must run every signature")
	}
	if n := srv.conns.Load(); n != 6 {
		t.Errorf("%d connections, want 6 (every distinct probe)", n)
	}
}

func TestSilentNeedsHTTPProbe(t *testing.T) {
	// A web server that ignores anything but an HTTP request
	_, port := startServer(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "GET ") {
				c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
				return
			}
		}
	})
	sigs := []HoneypotSignature{
		sig("banner", Step{InputType: "hex", Input: "", OutputMatchType: "regex", Output: "^220"}),
		sig("p3", step("HELP", "regex", "x")),
		sig("p4", step("QUIT", "regex", "x")),
		sig("p5", step("STAT", "regex", "x")),
		sig("http", step("GET / HTTP/1.1\r\nHost: x\r\n\r", "regex", "^HTTP/1.1 200")),
	}
	ps := newPortState(testLimits(3), sigs)
	got := runAll(ps, port, sigs)
	if ps.silent || strings.Join(got, ",") != "http" {
		t.Fatalf("silent=%t matched %v: a port must not be treated as silent before an HTTP probe went unanswered", ps.silent, got)
	}
}

func TestPortThatSpokeIsNeverSilent(t *testing.T) {
	_, port := startServer(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		line, _ := r.ReadString('\n')
		if strings.TrimSpace(line) == "PING" {
			c.Write([]byte("PONG\n"))
		}
		time.Sleep(time.Second)
	})
	sigs := []HoneypotSignature{
		sig("ping", step("PING", "string", "PONG")),
		sig("p2", step("A", "regex", "x")),
		sig("p3", step("B", "regex", "x")),
		sig("p4", step("C", "regex", "x")),
		sig("ping2", step("PING ", "string", "PONG")),
	}
	ps := newPortState(testLimits(1), sigs)
	runAll(ps, port, sigs)
	if ps.silent || ps.Skipped != 0 {
		t.Fatal("a port that has answered once must not be treated as silent")
	}
}

func TestUnreachablePortSkipped(t *testing.T) {
	ps := newPortState(testLimits(3), nil)
	// 192.0.2.0/24 (TEST-NET-1) is never routed; force the connect timeout path directly
	ps.unreachable = true
	if runRawSignature(ps, "192.0.2.1", 9, "tcp", sig("x", step("a", "regex", "."))) || ps.Skipped != 1 {
		t.Fatal("an unreachable port should skip its signatures")
	}
}

func TestDialTimeoutMarksUnreachable(t *testing.T) {
	ps := newPortState(testLimits(3), nil)
	ps.limits.Dial = time.Nanosecond
	runRawSignature(ps, "192.0.2.1", 9, "tcp", sig("x", step("a", "regex", ".")))
	if !ps.unreachable {
		t.Skip("connect did not time out on this host's network")
	}
	ps0 := newPortState(testLimits(0), nil)
	ps0.limits.Dial = time.Nanosecond
	runRawSignature(ps0, "192.0.2.1", 9, "tcp", sig("x", step("a", "regex", ".")))
	if ps0.unreachable {
		t.Fatal("-silent-probes 0 must not skip on a connect timeout")
	}
}

func TestReadCapStopsDripFeed(t *testing.T) {
	_, port := startServer(t, func(c net.Conn) {
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	resp, _, silent, err := readReply(conn, start, testLimits(3))
	took := time.Since(start)
	if err != nil || silent || len(resp) == 0 {
		t.Fatalf("resp %d bytes, silent %t, err %v", len(resp), silent, err)
	}
	if took > 1500*time.Millisecond {
		t.Fatalf("read took %s, the cap is 1s", took)
	}
}

func TestFirstByteTimeout(t *testing.T) {
	_, port := startServer(t, func(c net.Conn) {
		time.Sleep(400 * time.Millisecond)
		c.Write([]byte("late\n"))
		time.Sleep(time.Second)
	})
	dial := func() net.Conn {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	c1 := dial()
	defer c1.Close()
	_, _, silent, err := readReply(c1, time.Now(), testLimits(3))
	if !silent || !errors.Is(err, errReadTimeout) {
		t.Fatalf("a 200ms first-byte timeout should see silence, got silent=%t err=%v", silent, err)
	}
	c2 := dial()
	defer c2.Close()
	l := testLimits(3)
	l.FirstByte = time.Second
	l.ReadCap = 2 * time.Second
	out := runStep(c2, Step{InputType: "hex", Input: ""}, l)
	if out.Err != nil || out.Response != "late\n" || out.Elapsed < 350*time.Millisecond {
		t.Fatalf("got %+v", out)
	}
}

func TestWriteDeadlinePerWrite(t *testing.T) {
	// Two steps whose total time exceeds the connect timeout: each write gets its own deadline
	_, port := startServer(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
			c.Write([]byte("ok:" + strings.TrimSpace(line) + "\n"))
		}
	})
	l := testLimits(3)
	l.Dial = 300 * time.Millisecond
	l.FirstByte = time.Second
	l.ReadCap = 2 * time.Second
	s := sig("slow", step("one", "string", "ok:one"), step("two", "string", "ok:two"))
	if !runRawSignature(newPortState(l, nil), "127.0.0.1", port, "tcp", s) {
		t.Fatal("the second write should not inherit the connect deadline")
	}
}

func TestLimitsFor(t *testing.T) {
	l := limitsFor(35)
	if l.FirstByte != 35*time.Second || l.ReadCap != 45*time.Second || l.Dial != 35*time.Second {
		t.Fatalf("defaults wrong: %+v", l)
	}
	*firstByteTimeout, *readCap = 2, 1
	defer func() { *firstByteTimeout, *readCap = 0, 0 }()
	l = limitsFor(5)
	if l.FirstByte != 2*time.Second || l.ReadCap != 2*time.Second {
		t.Fatalf("flags not applied (cap below first byte is raised): %+v", l)
	}
}

func TestIsSSHExecSignature(t *testing.T) {
	cmd := HoneypotSignature{Steps: []Step{{InputType: "string", Input: "uname -a", OutputMatchType: "regex", Output: "x"}}}
	cases := []struct {
		name string
		sig  HoneypotSignature
		want bool
	}{
		{"shell command", cmd, true},
		{"no input_type", HoneypotSignature{Steps: []Step{{Input: "id", OutputMatchType: "regex"}}}, true},
		{"hex input", HoneypotSignature{Steps: []Step{{InputType: "hex", Input: "00"}}}, false},
		{"empty input", HoneypotSignature{Steps: []Step{{InputType: "string", Input: ""}}}, false},
		{"whitespace input", HoneypotSignature{Steps: []Step{{InputType: "string", Input: "\r"}}}, false},
		{"ssh banner", HoneypotSignature{Steps: []Step{{InputType: "string", Input: "SSH-2.0-OpenSSH_9.2p1\r"}}}, false},
		{"http request", HoneypotSignature{Steps: []Step{{InputType: "string", Input: "GET / HTTP/1.1\r\n\r\n"}}}, false},
		{"silent close", HoneypotSignature{Steps: []Step{{InputType: "string", Input: "x", OutputMatchType: "no-response"}}}, false},
		{"reconnect", HoneypotSignature{Steps: []Step{{InputType: "string", Input: "x", Reconnect: true}}}, false},
		{"timing", HoneypotSignature{Steps: []Step{{InputType: "string", Input: "x", MaxResponseMs: 500}}}, false},
		{"override true", HoneypotSignature{SSHExec: "true", Steps: []Step{{InputType: "hex", Input: "00"}}}, true},
		{"override false", HoneypotSignature{SSHExec: "false", Steps: cmd.Steps}, false},
		{"no steps", HoneypotSignature{}, false},
	}
	for _, c := range cases {
		if got := isSSHExecSignature(c.sig); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
