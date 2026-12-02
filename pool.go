package main

import (
	"fmt"
	"sync"
	"time"

	"github.com/TwiN/go-color"
)

// probeFlight is a first-step probe being sent by one signature (the leader). Others
// with the same input wait for it instead of sending it again.
type probeFlight struct {
	done chan struct{}
	ok   bool // the probe was sent and out holds its outcome
	out  probeOutcome
}

// sigRun is one signature's run against a port: what happened on the wire, kept until
// the run is committed in signature order
type sigRun struct {
	sig         HoneypotSignature
	skipped     bool         // not run, as the committed state already ruled it out
	firstValid  bool         // first holds the outcome used for the first step
	first       probeOutcome // the first step's outcome (sent by this run or shared)
	shared      bool         // the first step was answered by another signature's probe
	resent      bool         // the first step passed on a shared reply, so the signature ran on its own connection
	resentFirst probeOutcome // the first step's outcome on that own connection
	resentValid bool
	dialTimeout bool // a connect attempt timed out
	matched     bool
}

type decisionKind int

const (
	decideSkip   decisionKind = iota // ruled out by the committed state
	decideShared                     // answer the first step from an outcome or a probe in flight
	decideLead                       // send the first step (and register it, if it can be shared)
)

type decision struct {
	kind   decisionKind
	out    probeOutcome // decideShared with flight == nil: the outcome to use
	flight *probeFlight // decideShared: the probe to wait for; decideLead: the probe this run must resolve
}

// decideLocked chooses how a run starts. The caller holds ps.mu. Signatures must be
// decided in signature order (a run is decided in the same critical section that hands
// it out), so a probe that an earlier signature will send is always visible here. The
// committed state only ever holds signatures before this one, and its unreachable and
// silent flags never clear, so a skip decided here is also what the commit decides.
func (ps *portState) decideLocked(r *sigRun, host string, port int) decision {
	if ps.unreachable {
		return decision{kind: decideSkip}
	}
	first := r.sig.Steps[0]
	key, cacheable := probeKey(first)
	if cacheable {
		if out, ok := ps.outcomes[key]; ok {
			return decision{kind: decideShared, out: out}
		}
		if f, ok := ps.flights[key]; ok {
			return decision{kind: decideShared, flight: f}
		}
	}
	if ps.silent && !canMatchEmpty(first) {
		if *verbose {
			fmt.Println(color.Ize(color.Yellow, fmt.Sprintf("[Verbose] Skipping signature '%s' on %s:%d: the port has not answered %d probes", r.sig.Name, host, port, len(ps.silentKeys))))
		}
		return decision{kind: decideSkip}
	}
	d := decision{kind: decideLead}
	if cacheable {
		d.flight = &probeFlight{done: make(chan struct{})}
		ps.flights[key] = d.flight
	}
	return d
}

// resolveFlight publishes a leader's first-step outcome (ok) or its failure to send it,
// and wakes the signatures waiting for it
func (ps *portState) resolveFlight(step Step, f *probeFlight, out probeOutcome, ok bool) {
	if f == nil {
		return
	}
	key, _ := probeKey(step)
	ps.mu.Lock()
	delete(ps.flights, key)
	if ok {
		f.ok, f.out = true, out
		if _, seen := ps.outcomes[key]; !seen {
			ps.outcomes[key] = out
		}
	}
	ps.mu.Unlock()
	close(f.done)
}

// execute runs a decided signature on the wire. It never holds more than one
// connection at a time, so the number of open connections to the port never exceeds
// the number of workers.
func (ps *portState) execute(r *sigRun, d decision, host string, port int, proto string) {
	randToken := newRandToken()
	steps := make([]Step, len(r.sig.Steps))
	for i, s := range r.sig.Steps {
		steps[i] = applyRandToken(s, randToken)
	}
	elapsed := make([]time.Duration, len(steps))
	for {
		switch d.kind {
		case decideSkip:
			r.skipped = true
			return
		case decideShared:
			out := d.out
			if d.flight != nil {
				<-d.flight.done
				if !d.flight.ok {
					// The leader could not send the probe: decide again (send it, or follow a newer one)
					ps.mu.Lock()
					d = ps.decideLocked(r, host, port)
					ps.mu.Unlock()
					continue
				}
				out = d.flight.out
			}
			r.first, r.firstValid, r.shared = out, true, true
			elapsed[0] = out.Elapsed
			if !stepPasses(steps[0], out, elapsed, 0) {
				return
			}
			if len(steps) == 1 {
				r.matched = true
				return
			}
			// A multi-step signature whose first step would pass runs on its own connection
			r.resent = true
			r.matched = ps.runSteps(r, steps, elapsed, host, port, proto, nil)
			return
		case decideLead:
			r.matched = ps.runSteps(r, steps, elapsed, host, port, proto, d.flight)
			return
		}
	}
}

// runSteps runs all of a signature's steps on a connection of its own. As the leader
// of a shared probe (flight != nil) it publishes the first step's outcome as soon as it
// has it, before any later step.
func (ps *portState) runSteps(r *sigRun, steps []Step, elapsed []time.Duration, host string, port int, proto string, flight *probeFlight) bool {
	resolved := false
	defer func() {
		if !resolved {
			ps.resolveFlight(r.sig.Steps[0], flight, probeOutcome{}, false)
		}
	}()
	conn, err := dialLimited(host, port, proto, ps.limits.Dial)
	if err != nil {
		if *debug {
			fmt.Println(color.Ize(color.Red, fmt.Sprintf("[Debug] Unable to connect to host %s:%d: %s", host, port, err)))
		}
		r.dialTimeout = isTimeout(err)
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
			ps.mu.Lock()
			ps.Sent++
			if out.Silent {
				key, _ := probeKey(r.sig.Steps[0])
				ps.wireSilent[key] = true
			}
			ps.mu.Unlock()
			if r.resent {
				r.resentFirst, r.resentValid = out, true
			} else {
				r.first, r.firstValid = out, true
				ps.resolveFlight(r.sig.Steps[0], flight, out, true)
				resolved = true
			}
		}
		elapsed[i] = out.Elapsed
		if hasTimingConstraint(step) && *verbose && out.Err == nil {
			fmt.Println(color.Ize(color.Purple, fmt.Sprintf("[Verbose] Signature '%s' step %d on %s:%d answered in %d ms", r.sig.Name, i+1, host, port, elapsed[i].Milliseconds())))
		}
		if !stepPasses(step, out, elapsed, i) {
			return false
		}
	}
	return true
}

// commitLocked replays a finished run against the committed state exactly as the
// sequential engine would have run it, and returns whether the signature matched. The
// caller holds ps.mu and commits runs strictly in signature order.
func (ps *portState) commitLocked(r *sigRun) bool {
	if ps.unreachable {
		ps.Skipped++
		return false
	}
	first := r.sig.Steps[0]
	key, cacheable := probeKey(first)
	if _, ok := ps.cache[key]; cacheable && ok {
		// Answered from an earlier signature's probe
		if !r.resent {
			ps.Reused++
			return r.matched
		}
		if r.dialTimeout && ps.limits.SilentProbes > 0 {
			ps.unreachable = true
		}
		if r.resentValid {
			ps.record(first, r.resentFirst)
		}
		return r.matched
	}
	if ps.silent && !canMatchEmpty(first) {
		ps.Skipped++
		return false
	}
	// This signature's first step is the probe (whichever run put it on the wire). A
	// connect timeout counts only if it was this probe's own connect, not a resend's.
	if r.dialTimeout && !r.shared && ps.limits.SilentProbes > 0 {
		ps.unreachable = true
	}
	if r.firstValid {
		ps.record(first, r.first)
	}
	return r.matched
}

// runRawSignature runs one signature over raw TCP or UDP, using and filling the port's
// probe cache, and commits it at once. It reports whether the signature matched.
func runRawSignature(ps *portState, host string, port int, proto string, sig HoneypotSignature) bool {
	if len(sig.Steps) == 0 {
		return false
	}
	r := &sigRun{sig: sig}
	ps.mu.Lock()
	d := ps.decideLocked(r, host, port)
	ps.mu.Unlock()
	ps.execute(r, d, host, port, proto)
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.commitLocked(r)
}

// runPortSignatures runs a port's signatures through a pool of workers and returns, for
// each signature in order, whether it matched. Workers take signatures in order; a
// first-step input is sent once however many signatures share it; at most workers
// connections are open to the port at a time; results are committed in signature order,
// so the silent and unreachable rules (and the results) are those of a sequential run.
// workers 1 is the sequential engine.
func runPortSignatures(ps *portState, host string, port int, proto string, sigs []HoneypotSignature, workers int) []bool {
	matched := make([]bool, len(sigs))
	if len(sigs) == 0 {
		return matched
	}
	if workers < 1 {
		workers = 1
	}
	if workers > len(sigs) {
		workers = len(sigs)
	}
	runs := make([]*sigRun, len(sigs))
	next, frontier := 0, 0
	done := make(chan struct{})
	progress := sync.NewCond(&ps.mu)
	// hold is true while enough probes have drawn silence on the wire to make the port
	// silent, but the signatures in flight have not been committed yet (and nothing
	// committed so far has spoken): new probes wait for the commit, so a silent port does
	// not draw a second wave of probes that would then be skipped
	hold := func() bool {
		return ps.limits.SilentProbes > 0 && !ps.silent && !ps.spoke &&
			len(ps.wireSilent) >= ps.limits.SilentProbes && frontier < next
	}
	worker := func() {
		defer func() { done <- struct{}{} }()
		for {
			ps.mu.Lock()
			for next < len(sigs) && hold() {
				progress.Wait()
			}
			if next >= len(sigs) {
				ps.mu.Unlock()
				return
			}
			k := next
			next++
			r := &sigRun{sig: sigs[k]}
			var d decision
			if len(r.sig.Steps) == 0 {
				d = decision{kind: decideSkip}
			} else {
				if *verbose {
					fmt.Println(color.Ize(color.Green, fmt.Sprintf("[Verbose] Testing signature '%s' on host %s:%d", r.sig.Name, host, port)))
				}
				d = ps.decideLocked(r, host, port)
			}
			ps.mu.Unlock()

			ps.execute(r, d, host, port, proto)

			ps.mu.Lock()
			runs[k] = r
			for frontier < len(sigs) && runs[frontier] != nil {
				if len(runs[frontier].sig.Steps) > 0 {
					matched[frontier] = ps.commitLocked(runs[frontier])
				}
				runs[frontier] = nil
				frontier++
			}
			progress.Broadcast()
			ps.mu.Unlock()
		}
	}
	for i := 0; i < workers; i++ {
		go worker()
	}
	for i := 0; i < workers; i++ {
		<-done
	}
	return matched
}
