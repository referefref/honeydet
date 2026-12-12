package main

import (
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func probeSSHServer(host string, port int, timeout int) bool {
	if *verbose {
		fmt.Printf("[Verbose] Checking if the service is an SSH server on host %s:%d\n", host, port)
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, time.Duration(timeout)*time.Second)
	if err != nil {
		if *verbose {
			fmt.Printf("[Verbose] Failed to connect to host %s:%d: %s\n", host, port, err)
		}
		return false
	}
	defer conn.Close()

	buffer := make([]byte, 256)
	conn.SetReadDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
	_, err = conn.Read(buffer)
	if err != nil {
		if *verbose {
			fmt.Printf("[Verbose] Failed to read from host %s:%d: %s\n", host, port, err)
		}
		return false
	}

	isSSH := strings.Contains(string(buffer), "SSH")
	if *verbose {
		fmt.Printf("[Verbose] SSH service detected on host %s:%d: %t\n", host, port, isSSH)
	}
	return isSSH
}

func authenticateSSH(host string, port int, username, password string, timeout int) (*ssh.Client, error) {
	if *verbose {
		fmt.Printf("[Verbose] Preparing to authenticate via SSH on %s:%d with username '%s'\n", host, port, username)
	}

	config := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         time.Duration(timeout) * time.Second,
	}

	if *verbose {
		fmt.Printf("[Verbose] SSH client configuration set. Dialing TCP connection to %s:%d\n", host, port)
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	client, err := ssh.Dial("tcp", address, config)
	if err != nil {
		if *verbose {
			fmt.Printf("[Verbose] Failed to establish SSH connection to %s:%d: %s\n", host, port, err)
		}
		return client, err
	}

	if *verbose {
		fmt.Printf("[Verbose] SSH connection established and authenticated to %s:%d\n", host, port)
	}

	return client, err
}

// sshProtocolInput matches inputs that are SSH or HTTP protocol data rather than shell commands
var sshProtocolInput = regexp.MustCompile(`^(SSH-|[A-Z]+ \S+ HTTP/)`)

// isSSHExecSignature reports whether a signature's steps are shell commands to run over an
// authenticated SSH session. Signatures that probe the raw service (hex or empty input, SSH or
// HTTP protocol text, silent-close checks, reconnects or timing) run on a plain connection
// instead, as they do without credentials. The ssh_exec field overrides the decision.
func isSSHExecSignature(s HoneypotSignature) bool {
	if v, err := strconv.ParseBool(s.SSHExec); err == nil {
		return v
	}
	for _, st := range s.Steps {
		if st.InputType != "" && st.InputType != "string" {
			return false
		}
		if strings.TrimSpace(st.Input) == "" || sshProtocolInput.MatchString(st.Input) {
			return false
		}
		if st.OutputMatchType == "no-response" || st.Reconnect || hasTimingConstraint(st) {
			return false
		}
	}
	return len(s.Steps) > 0
}

// executeSSHCommand runs step.Input as an exec request and returns its output.
// By default it waits up to 10 s for the channel to close and returns nothing if it
// does not. A step that sets close_stdin or read_wait_ms opts in to streaming mode:
// stdin is closed after the command when close_stdin is set, output is collected as it
// arrives, and whatever arrived by the deadline is returned (with a timeout error), for
// shells such as LLM-driven ones that answer but keep the session open.
func executeSSHCommand(client *ssh.Client, step Step) (string, error) {
	command := step.Input
	if *verbose {
		fmt.Printf("[Verbose] Opening SSH session channel to execute command\n")
	}

	// Use a raw channel and send exec without want-reply. Some honeypots (e.g. Cowrie)
	// send output and close the channel before replying to the exec request, which makes
	// session.Run/CombinedOutput return EOF and discard the output.
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		if *verbose {
			fmt.Printf("[Verbose] Failed to open SSH session channel: %s\n", err)
		}
		return "", err
	}
	defer channel.Close()
	go ssh.DiscardRequests(requests)

	if *verbose {
		fmt.Printf("[Verbose] SSH channel open. Executing command: %s\n", command)
	}

	payload := ssh.Marshal(struct{ Command string }{command})
	if _, err := channel.SendRequest("exec", false, payload); err != nil {
		return "", err
	}
	if step.CloseStdin {
		channel.CloseWrite()
	}

	wait := 10 * time.Second
	if step.ReadWaitMs > 0 {
		wait = time.Duration(step.ReadWaitMs) * time.Millisecond
	}
	streaming := step.CloseStdin || step.ReadWaitMs > 0

	// One buffer per stream. finished marks a stream whose reader reached EOF.
	var mu sync.Mutex
	var bufs [2]strings.Builder
	var finished [2]bool
	done := make(chan struct{}, 2)
	read := func(idx int, r io.Reader) {
		buf := make([]byte, 4096)
		for {
			n, e := r.Read(buf)
			mu.Lock()
			if n > 0 {
				bufs[idx].Write(buf[:n])
			}
			if e != nil {
				finished[idx] = true
			}
			mu.Unlock()
			if e != nil {
				done <- struct{}{}
				return
			}
		}
	}
	go read(0, channel)
	go read(1, channel.Stderr())

	// collect returns finished streams only, or everything received in streaming mode
	collect := func() string {
		mu.Lock()
		defer mu.Unlock()
		var out strings.Builder
		for k := range bufs {
			if streaming || finished[k] {
				out.WriteString(bufs[k].String())
			}
		}
		return out.String()
	}

	deadline := time.After(wait)
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-deadline:
			partial := collect()
			channel.Close()
			if *verbose {
				fmt.Printf("[Verbose] SSH command timed out\n")
			}
			return partial, fmt.Errorf("SSH command timed out")
		}
	}

	result := collect()
	if *verbose {
		fmt.Printf("[Verbose] Command executed. Output: %s\n", result)
	}

	return result, nil
}
