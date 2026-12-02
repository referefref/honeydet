package main

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// concurrencyServer answers each line with "ok:<line>" after a delay and records the
// most connections it had open at once
type concurrencyServer struct {
	open, peak atomic.Int32
	conns      atomic.Int32
	mu         sync.Mutex
	lines      map[string]int
}

func startConcurrencyServer(t *testing.T, delay func(line string) time.Duration) (*concurrencyServer, int) {
	t.Helper()
	cs := &concurrencyServer{lines: map[string]int{}}
	_, port := startServer(t, func(c net.Conn) {
		cs.conns.Add(1)
		n := cs.open.Add(1)
		defer cs.open.Add(-1)
		for {
			p := cs.peak.Load()
			if n <= p || cs.peak.CompareAndSwap(p, n) {
				break
			}
		}
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			cs.mu.Lock()
			cs.lines[line]++
			cs.mu.Unlock()
			time.Sleep(delay(line))
			c.Write([]byte("ok:" + line + "\n"))
		}
	})
	return cs, port
}

func fixedDelay(d time.Duration) func(string) time.Duration {
	return func(string) time.Duration { return d }
}

func names(sigs []HoneypotSignature, matched []bool) string {
	var hit []string
	for i, m := range matched {
		if m {
			hit = append(hit, sigs[i].Name)
		}
	}
	return strings.Join(hit, ",")
}

// countedConn decrements the open count once when closed
type countedConn struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// countDials wraps dialNet to record the most connections the engine holds open at once
func countDials(t *testing.T) (open, peak *atomic.Int32) {
	open, peak = new(atomic.Int32), new(atomic.Int32)
	orig := dialNet
	dialNet = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c, err := orig(network, address, timeout)
		if err != nil {
			return nil, err
		}
		n := open.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		return &countedConn{Conn: c, open: open}, nil
	}
	t.Cleanup(func() { dialNet = orig })
	return open, peak
}

func TestPoolBoundsConnections(t *testing.T) {
	cs, port := startConcurrencyServer(t, fixedDelay(30*time.Millisecond))
	open, peak := countDials(t)
	var sigs []HoneypotSignature
	for i := 0; i < 16; i++ {
		in := fmt.Sprintf("p%d", i)
		sigs = append(sigs, sig(in, step(in, "string", "ok:"+in)))
		// multi-step, with a reconnect between steps
		two := step("q"+in, "string", "ok:q"+in)
		two.Reconnect = true
		sigs = append(sigs, sig("m"+in, step("x"+in, "string", "ok:x"+in), two))
	}
	for _, workers := range []int{1, 4, 8} {
		peak.Store(0)
		cs.peak.Store(0)
		matched := runPortSignatures(newPortState(testLimits(3), sigs), "127.0.0.1", port, "tcp", sigs, workers)
		for i, m := range matched {
			if !m {
				t.Fatalf("workers %d: %s did not match", workers, sigs[i].Name)
			}
		}
		if p := peak.Load(); p > int32(workers) {
			t.Errorf("workers %d: %d connections open at once", workers, p)
		} else if workers > 1 && p < 2 {
			t.Errorf("workers %d: signatures did not run in parallel (peak %d)", workers, p)
		}
		if n := open.Load(); n != 0 {
			t.Errorf("workers %d: %d connections left open", workers, n)
		}
	}
}

func TestPoolSendsSharedProbeOnce(t *testing.T) {
	cs, port := startConcurrencyServer(t, fixedDelay(100*time.Millisecond))
	var sigs []HoneypotSignature
	for i := 0; i < 50; i++ {
		want := "ok:same"
		if i%3 == 0 {
			want = "nope"
		}
		sigs = append(sigs, sig(fmt.Sprintf("s%d", i), step("same", "string", want)))
	}
	ps := newPortState(testLimits(3), sigs)
	start := time.Now()
	matched := runPortSignatures(ps, "127.0.0.1", port, "tcp", sigs, 8)
	took := time.Since(start)
	for i, m := range matched {
		if m != (i%3 != 0) {
			t.Fatalf("%s: matched %t", sigs[i].Name, m)
		}
	}
	if n := cs.conns.Load(); n != 1 || cs.lines["same"] != 1 || ps.Sent != 1 {
		t.Errorf("%d connections, %d sends, Sent %d: the shared probe must go out once", n, cs.lines["same"], ps.Sent)
	}
	if ps.Probes != 1 || ps.Reused != 49 {
		t.Errorf("probes %d reused %d, want 1 and 49", ps.Probes, ps.Reused)
	}
	if took > time.Second {
		t.Errorf("took %s: waiters should share the one 100 ms probe", took)
	}
}

// sequentialAndParallel runs the same signatures against one port with one worker and
// with eight, and checks the results and the committed counters agree
func sequentialAndParallel(t *testing.T, port int, limits engineLimits, sigs []HoneypotSignature) (seq, par *portState, matched []bool) {
	t.Helper()
	seq = newPortState(limits, sigs)
	want := runPortSignatures(seq, "127.0.0.1", port, "tcp", sigs, 1)
	// the pool with one worker is the old loop: compare it with runRawSignature in order
	old := newPortState(limits, sigs)
	for i, s := range sigs {
		if runRawSignature(old, "127.0.0.1", port, "tcp", s) != want[i] {
			t.Fatalf("%s: one worker differs from the sequential engine", s.Name)
		}
	}
	if old.Probes != seq.Probes || old.Reused != seq.Reused || old.Skipped != seq.Skipped || old.Sent != seq.Sent || old.silent != seq.silent {
		t.Fatalf("one worker: counters differ from the sequential engine: %+v vs %+v", counters(seq), counters(old))
	}
	par = newPortState(limits, sigs)
	got := runPortSignatures(par, "127.0.0.1", port, "tcp", sigs, 8)
	if names(sigs, got) != names(sigs, want) {
		t.Fatalf("eight workers matched %q, one worker %q", names(sigs, got), names(sigs, want))
	}
	if counters(par) != counters(seq) {
		t.Fatalf("committed state differs: eight workers %+v, one worker %+v", counters(par), counters(seq))
	}
	return seq, par, want
}

type counterSet struct {
	Probes, Reused, Skipped int
	Silent, Unreachable     bool
	SilentKeys              int
}

func counters(ps *portState) counterSet {
	return counterSet{ps.Probes, ps.Reused, ps.Skipped, ps.silent, ps.unreachable, len(ps.silentKeys)}
}

func TestPoolSilentRuleMatchesSequential(t *testing.T) {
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
	for i := 0; i < 60; i++ {
		sigs = append(sigs, sig(fmt.Sprintf("extra%d", i), step(fmt.Sprintf("X%d", i), "regex", "x")))
	}
	sigs = append(sigs, sig("closes2", step("BYE", "no-response", "")))
	seq, par, matched := sequentialAndParallel(t, port, testLimits(3), sigs)
	if !seq.silent || !par.silent {
		t.Fatal("port should be marked silent")
	}
	if got := names(sigs, matched); got != "closes,closes2" {
		t.Fatalf("matched %q, want only the no-response signatures", got)
	}
	// Workers may send a few probes past the point the port turns silent, never more than
	// the pool holds in flight
	if extra := par.Sent - seq.Sent; extra > 8 {
		t.Errorf("eight workers sent %d probes, one worker %d", par.Sent, seq.Sent)
	}
	if srv.conns.Load() == 0 {
		t.Fatal("no connections")
	}
}

func TestPoolSilentRuleWithEarlyAnswer(t *testing.T) {
	// The port is silent to everything but one late probe: whether that probe runs depends
	// on the order, so eight workers must decide as one does
	_, port := startServer(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimSpace(line) == "LATE" {
				c.Write([]byte("here\n"))
			}
		}
	})
	sigs := silentSigs()[:4] // banner, banner2, http, p3: silent after these
	sigs = append(sigs, sig("late", step("LATE", "string", "here")))
	_, par, matched := sequentialAndParallel(t, port, testLimits(3), sigs)
	if names(sigs, matched) != "" || !par.silent {
		t.Fatalf("matched %q silent %t: the late probe is skipped once the port is silent", names(sigs, matched), par.silent)
	}
	// with the late probe first, the port has spoken and is never silent
	sigs = append([]HoneypotSignature{sigs[4]}, sigs[:4]...)
	_, par, matched = sequentialAndParallel(t, port, testLimits(3), sigs)
	if names(sigs, matched) != "late" || par.silent {
		t.Fatalf("matched %q silent %t", names(sigs, matched), par.silent)
	}
}

func TestPoolScenariosMatchSequential(t *testing.T) {
	_, echo := startServer(t, echoHandler)
	shared := []HoneypotSignature{
		sig("a", step("hi", "regex", "^echo:hi$")),
		sig("b", step("hi", "string", "nope")),
		sig("c", step("hi", "string", "echo")),
		sig("d", step("hi", "string", "echo:hi"), step("two", "string", "echo:two")),
		sig("e", step("hi", "string", "nope"), step("two", "string", "echo:two")),
		sig("f", step("r{{rand}}", "regex", "^echo:r[0-9a-f]{16}$")),
		sig("g", step("r{{rand}}", "regex", "^echo:r[0-9a-f]{16}$")),
	}
	_, par, matched := sequentialAndParallel(t, echo, testLimits(3), shared)
	if names(shared, matched) != "a,c,d,f,g" || par.Reused != 3 {
		t.Fatalf("matched %q reused %d", names(shared, matched), par.Reused)
	}

	_, quiet := startServer(t, func(c net.Conn) { time.Sleep(time.Second) })
	_, par, _ = sequentialAndParallel(t, quiet, testLimits(0), silentSigs())
	if par.silent || par.Skipped != 0 {
		t.Fatal("-silent-probes 0 must run every signature")
	}
}

func TestPoolUnreachablePort(t *testing.T) {
	ps := newPortState(testLimits(3), nil)
	ps.unreachable = true
	sigs := silentSigs()
	if names(sigs, runPortSignatures(ps, "192.0.2.1", 9, "tcp", sigs, 8)) != "" || ps.Skipped != len(sigs) || ps.Sent != 0 {
		t.Fatalf("an unreachable port should skip every signature: skipped %d sent %d", ps.Skipped, ps.Sent)
	}
}

func TestPoolResultOrder(t *testing.T) {
	// Replies take a different time per input, so the workers finish out of order
	delay := func(line string) time.Duration {
		h := fnv.New32a()
		h.Write([]byte(line))
		return time.Duration(h.Sum32()%80) * time.Millisecond
	}
	_, port := startConcurrencyServer(t, delay)
	var sigs Signatures
	var want []string
	for i := 0; i < 24; i++ {
		in := fmt.Sprintf("o%d", i)
		out := "ok:" + in
		if i%4 == 1 {
			out = "nope"
		} else {
			want = append(want, in)
		}
		s := sig(in, step(in, "string", out))
		sigs.Signatures = append(sigs.Signatures, s)
	}
	for _, workers := range []int{1, 8, 16} {
		var got []string
		for _, r := range detectHoneypot("127.0.0.1", []int{port}, "tcp", sigs, 1, true, nil, "", "", workers) {
			if r.IsHoneypot {
				got = append(got, r.HoneypotType)
			}
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("workers %d: results %v, want signature order %v", workers, got, want)
		}
	}
}

func TestSigWorkersFlagDefault(t *testing.T) {
	if *sigWorkers != 8 {
		t.Fatalf("-sig-workers default %d, want 8", *sigWorkers)
	}
}
