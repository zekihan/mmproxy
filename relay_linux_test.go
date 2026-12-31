//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func binaryHeader(source, destination netip.AddrPort, transport byte) []byte {
	v4 := source.Addr().Is4()
	family := byte(0x20)
	if v4 {
		family = 0x10
	}
	body := append(source.Addr().AsSlice(), destination.Addr().AsSlice()...)
	body = binary.BigEndian.AppendUint16(body, source.Port())
	body = binary.BigEndian.AppendUint16(body, destination.Port())
	head := append(bytes.Clone(signature), 0x21, family|transport, 0, byte(len(body)))
	return append(head, body...)
}

func TestWireHeaders(t *testing.T) {
	for _, tc := range []struct {
		wire      string
		transport byte
		reject    bool
		source    string
	}{
		{"PROXY TCP4 192.0.2.1 192.0.2.2 12345 22\r\n", 1, false, "192.0.2.1:12345"},
		{"PROXY TCP6 2001:db8::1 2001:db8::2 12345 22\r\n", 1, false, "[2001:db8::1]:12345"},
		{"PROXY UNKNOWN\r\n", 1, false, ""},
		{"PROXY TCP4 2001:db8::1 192.0.2.2 12345 22\r\n", 1, true, ""},
		{"PROXY TCP4 192.0.2.1 192.0.2.2 0123 22\r\n", 1, true, ""},
		{"PROXY TCP4 192.0.2.1 192.0.2.2 12345 22\r\n", 2, true, ""},
		{"PROXYBAD UNKNOWN\r\n", 1, true, ""},
	} {
		result, n := parseHeader([]byte(tc.wire), tc.transport)
		if tc.reject {
			if n >= 0 {
				t.Fatalf("accepted %q", tc.wire)
			}
			continue
		}
		if n != len(tc.wire) {
			t.Fatalf("header offset for %q = %d", tc.wire, n)
		}
		if tc.source == "" {
			if result.source.IsValid() {
				t.Fatal(result.source)
			}
		} else if result.source.String() != tc.source {
			t.Fatal(result.source)
		}
	}
	for _, transport := range []byte{1, 2} {
		src := netip.MustParseAddrPort("[2001:db8::8]:5000")
		dst := netip.MustParseAddrPort("[2001:db8::9]:22")
		header := binaryHeader(src, dst, transport)
		for i := range header {
			if _, n := parseHeader(header[:i], transport); n != 0 {
				t.Fatalf("truncated offset %d = %d", i, n)
			}
		}
		result, n := parseHeader(header, transport)
		if n != len(header) || result.source != src || result.destination != dst {
			t.Fatal(result, n)
		}
		header[12] = 0x20
		result, n = parseHeader(header, transport)
		if n != len(header) || result.source.IsValid() {
			t.Fatal(result, n)
		}
	}
}

func TestMixedAndBudget(t *testing.T) {
	if _, err := readConfig([]string{"-allow-raw-tcp", "-allow-unrestricted-peers"}, io.Discard); err == nil {
		t.Fatal("unrestricted peers enabled raw TCP without an allowlist")
	}
	path := filepath.Join(t.TempDir(), "allowed")
	if err := os.WriteFile(path, []byte("127.0.0.1/32\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := readConfig([]string{"-allow-raw-tcp", "-allowed-subnets", path}, io.Discard)
	if err != nil || !cfg.mixed {
		t.Fatal(cfg, err)
	}
	if _, err := readConfig([]string{"-p", "udp", "-allow-raw-tcp", "-allowed-subnets", path, "-allow-unrestricted-peers"}, io.Discard); err == nil {
		t.Fatal("unrestricted peers enabled raw mode for UDP")
	}
	if !headerCandidate([]byte("P")) || !headerCandidate([]byte("\r\n")) || headerCandidate([]byte("SSH-2.0")) {
		t.Fatal("detection")
	}
	var l limits
	l.sessionMax, l.fdMax = 4, 4
	if !l.admit(2) || !l.admit(2) || l.admit(1) {
		t.Fatal("overcommitted budget")
	}
	l.depart(2)
	if !l.admit(1) {
		t.Fatal("released capacity was lost")
	}
}

func TestListenerBudgetOverflow(t *testing.T) {
	if _, err := newLimits(config{workers: math.MaxInt}); err == nil {
		t.Fatal("accepted more listeners than the descriptor limit permits")
	}
}

func TestAdmissionReclaimsIdlePipe(t *testing.T) {
	l := &limits{sessionMax: 2, fdMax: 4}
	l.newPipePool() // The accepting worker has no cached pipe of its own.
	w := worker{limits: l, listener: -1, poller: -1, pipes: l.newPipePool()}
	defer w.close()
	if !l.admit(2) {
		t.Fatal("initial admission failed")
	}
	p, err := w.getPipe()
	if err != nil {
		t.Fatal(err)
	}
	flow := direction{pipe: p}
	defer w.putPipe(&flow)
	if l.admit(2) {
		t.Fatal("admission displaced a pipe in use")
	}
	w.putPipe(&flow)
	if len(w.pipes) != 1 || l.fdUsed.Load() != 4 {
		t.Fatal("empty pipe was not cached against the descriptor budget")
	}
	if !l.admit(2) {
		t.Fatal("an idle pipe blocked admission below the session limit")
	}
	if len(w.pipes) != 0 || l.fdUsed.Load() != 4 {
		t.Fatal("pipe reservation was not transferred to the new session")
	}
	for _, fd := range p {
		if err := syscall.Fstat(fd, &syscall.Stat_t{}); err != syscall.EBADF {
			t.Fatalf("expected reclaimed pipe descriptor %d to be closed, got %v", fd, err)
		}
	}
	l.depart(2)
	l.depart(2)
	if l.fdUsed.Load() != 0 || l.sessions.Load() != 0 {
		t.Fatal("descriptor or session budget was not released")
	}
}

func TestCoincidentRawAndHeaderDeadlines(t *testing.T) {
	var front pipe
	if err := syscall.Pipe2(front[:], syscall.O_NONBLOCK|syscall.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(front[1]) }()
	conn := &session{
		front: front[0], back: -1, buffer: make([]byte, headerSize),
		upload: direction{pipe: pipe{-1, -1}}, download: direction{pipe: pipe{-1, -1}},
	}
	w := worker{
		listener: -1, poller: -1, cfg: config{mixed: true},
		sessions: map[uint64]*session{1: conn}, limits: &limits{sessionMax: 1, fdMax: 2},
	}
	defer w.close()
	if !w.limits.admit(2) {
		t.Fatal("initial admission failed")
	}
	deadline := time.Now()
	w.headers.push(timer{1, deadline})
	w.detection.push(timer{1, deadline})
	if wait := w.processTimers(deadline.Add(-time.Millisecond)); wait != 1 {
		t.Fatalf("wait before detection = %d ms, want 1", wait)
	}
	// A partial prefix makes the detection read observable without starting a backend dial.
	if _, err := syscall.Write(front[1], []byte("P")); err != nil {
		t.Fatal(err)
	}
	w.processTimers(deadline)
	if conn.used != 1 {
		t.Fatal("the header deadline closed the session before raw detection ran")
	}
	if len(w.sessions) != 0 || w.limits.sessions.Load() != 0 {
		t.Fatal("incomplete prefix survived the header deadline")
	}
}

func TestUDPIdleExpiryBetweenSweeps(t *testing.T) {
	for _, event := range []string{"lookup", "reply"} {
		t.Run(event, func(t *testing.T) {
			var fds pipe
			if err := syscall.Pipe2(fds[:], syscall.O_NONBLOCK|syscall.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = syscall.Close(fds[1]) }()
			key := flowKey{peer: netip.MustParseAddrPort("192.0.2.1:443")}
			now := time.Now()
			flow := &udpFlow{key: key, fd: fds[0], touched: now}
			w := udpWorker{
				cfg: config{udpIdle: time.Second}, limits: &limits{sessionMax: 1, fdMax: 1},
				ids: map[flowKey]uint64{key: 1}, flows: map[uint64]*udpFlow{1: flow},
			}
			defer w.remove(1)
			if !w.limits.admit(1) {
				t.Fatal("initial admission failed")
			}
			// A cache miss must stop at admission without opening a socket.
			w.limits.sessionMax = 0
			if got, err := w.getFlow(key, nil, now); got != flow || err != nil {
				t.Fatal("lost active flow", err)
			}
			flow.touched = now.Add(-w.cfg.udpIdle)
			if event == "lookup" {
				if got, err := w.getFlow(key, nil, now); got != nil || err != syscall.EMFILE {
					t.Fatalf("expected a new admission at idle expiry, reused=%t err=%v", got == flow, err)
				}
			} else {
				w.reply(1, make([]byte, 1))
			}
			if len(w.ids) != 0 || len(w.flows) != 0 || w.limits.sessions.Load() != 0 || w.limits.fdUsed.Load() != 0 {
				t.Fatal("expired flow retained its lookup or admission slot")
			}
			if err := syscall.Fstat(fds[0], &syscall.Stat_t{}); err != syscall.EBADF {
				t.Fatalf("expected expired flow descriptor to be closed, got %v", err)
			}
		})
	}
}

func TestAddressFlags(t *testing.T) {
	cfg, err := readConfig([]string{"-l", "localhost:8443", "-4", "localhost:443", "-allow-unrestricted-peers"}, io.Discard)
	if err != nil || !cfg.front.Addr().IsLoopback() || !cfg.back4.Addr().Is4() {
		t.Fatal(cfg, err)
	}
	path := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig([]string{"-allow-unrestricted-peers", "-allowed-destinations", path}, io.Discard); err == nil {
		t.Fatal("-allowed-destinations accepted an empty allowlist")
	}
}

func TestDestinationAllowlistPath(t *testing.T) {
	args := []string{"-dynamic-destination", "-allow-unrestricted-peers"}
	if _, err := readConfig(args, io.Discard); err != nil {
		t.Fatalf("omitted destination list: %v", err)
	}
	if _, err := readConfig(append(args, "-allowed-destinations="), io.Discard); err == nil || !strings.Contains(err.Error(), "-allowed-destinations") {
		t.Fatalf("expected a destination file path error, got %v", err)
	}
	path := filepath.Join(t.TempDir(), "destinations")
	if err := os.WriteFile(path, []byte("192.0.2.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := readConfig(append(args, "-allowed-destinations", path), io.Discard)
	if err != nil || len(cfg.destinations) != 1 || cfg.destinations[0] != netip.MustParsePrefix("192.0.2.0/24") {
		t.Fatal(cfg.destinations, err)
	}
}

func TestScopedAddressFlags(t *testing.T) {
	front := netip.MustParseAddrPort("[fe80::1%front0]:8443")
	back := netip.MustParseAddrPort("[fe80::2%back0]:443")
	cfg, err := readConfig([]string{"-l", front.String(), "-6", back.String(), "-allow-unrestricted-peers"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.front != front || cfg.back6 != back {
		t.Fatalf("got listener %s and backend %s, want %s and %s", cfg.front, cfg.back6, front, back)
	}
}

func TestPeerTrustFlags(t *testing.T) {
	if _, err := readConfig([]string{"-allowed-subnets=", "-allow-unrestricted-peers"}, io.Discard); err == nil {
		t.Fatal("unrestricted peers accepted a blank allowlist path")
	}
	dir := t.TempDir()
	for name, contents := range map[string]string{
		"empty": "", "whitespace": " \t\n", "comments": " # trusted peers\n# none\n",
		"valid": "# trusted peers\n127.0.0.1/32 # local proxy\n", "invalid": "not-a-cidr\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, protocol := range []string{"tcp", "udp"} {
		for _, tc := range []struct {
			name, path, wantError string
			unrestricted          bool
		}{
			{name: "omitted", wantError: "configure -allowed-subnets"},
			{name: "unrestricted", unrestricted: true},
			{name: "empty", path: "empty", wantError: "empty peer allowlist"},
			{name: "whitespace", path: "whitespace", wantError: "empty peer allowlist"},
			{name: "comment-only-with-opt-in", path: "comments", wantError: "empty peer allowlist", unrestricted: true},
			{name: "invalid-with-opt-in", path: "invalid", wantError: "-allowed-subnets:", unrestricted: true},
			{name: "missing-with-opt-in", path: "missing", wantError: "-allowed-subnets:", unrestricted: true},
			{name: "restricted", path: "valid"},
			{name: "restricted-with-opt-in", path: "valid", unrestricted: true},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				args := []string{"-p", protocol}
				if tc.path != "" {
					args = append(args, "-allowed-subnets", filepath.Join(dir, tc.path))
				}
				if tc.unrestricted {
					args = append(args, "-allow-unrestricted-peers")
				}
				cfg, err := readConfig(args, io.Discard)
				if tc.wantError != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantError) {
						t.Fatalf("expected %q error, got %v", tc.wantError, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !permitted(cfg.peers, netip.MustParseAddr("127.0.0.1")) ||
					permitted(cfg.peers, netip.MustParseAddr("127.0.0.2")) != (tc.path == "") {
					t.Fatalf("unexpected peer admission for %v", cfg.peers)
				}
			})
		}
	}
}

func runProxy(t *testing.T, protocol string, cfg config, executable string, extra ...string) netip.AddrPort {
	t.Helper()
	var front netip.AddrPort
	if protocol == "tcp" {
		socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		front = socket.Addr().(*net.TCPAddr).AddrPort()
		socket.Close()
	} else {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		front = socket.LocalAddr().(*net.UDPAddr).AddrPort()
		socket.Close()
	}
	args := append([]string{"-p", protocol, "-l", front.String(), "-4", cfg.back4.String(), "-6", cfg.back6.String(), "-listeners", "2", "-mark", "123", "-close-after", "1", "-v", "1"}, extra...)
	command := exec.Command(executable, args...)
	output := filepath.Join(t.TempDir(), "proxy.log")
	log, err := os.Create(output)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command.Stdout, command.Stderr = log, log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Signal(syscall.SIGTERM)
		if err := command.Wait(); err != nil && command.ProcessState == nil {
			t.Log(err)
		}
		if t.Failed() {
			if data, err := os.ReadFile(output); err == nil {
				t.Logf("proxy output: %s", data)
			}
		}
	})
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		if data, _ := os.ReadFile(output); bytes.Contains(data, []byte("listening")) {
			return front
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("proxy did not start")
	return front
}

func TestNamespaceCompatibility(t *testing.T) {
	if os.Getenv("MMPROXY_TEST_NETNS") != "1" {
		t.Skip("requires isolated user and network namespaces")
	}
	if err := applyRouting(123, 32765); err != nil {
		t.Fatal(err)
	}
	if err := applyRouting(123, 32765); err != nil {
		t.Fatal(err)
	}
	execPath := os.Getenv("MMPROXY_TEST_BINARY")
	if execPath == "" {
		t.Fatal("MMPROXY_TEST_BINARY not set")
	}
	loop4 := netip.MustParseAddrPort("127.0.0.1:0")
	loop6 := netip.MustParseAddrPort("[::1]:0")
	allow := filepath.Join(t.TempDir(), "allowed")
	if err := os.WriteFile(allow, []byte("127.0.0.1/32\n"), 0600); err != nil {
		t.Fatal(err)
	}
	candidates := map[string]string{"first-party": execPath}
	if stock := os.Getenv("MMPROXY_TEST_UPSTREAM"); stock != "" {
		candidates["upstream"] = stock
	}
	for name, exe := range candidates {
		var peerFlags []string
		if name == "first-party" {
			peerFlags = []string{"-allowed-subnets", allow}
		}
		t.Run(name+"/tcp", func(t *testing.T) {
			v4, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(loop4))
			if err != nil {
				t.Fatal(err)
			}
			defer v4.Close()
			v6, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(loop6))
			if err != nil {
				t.Fatal(err)
			}
			defer v6.Close()
			cfg := config{back4: v4.Addr().(*net.TCPAddr).AddrPort(), back6: v6.Addr().(*net.TCPAddr).AddrPort()}
			front := runProxy(t, "tcp", cfg, exe, peerFlags...)
			for i := 0; i < 2; i++ {
				if i == 1 && name == "upstream" {
					continue
				}
				source, target, backend := netip.MustParseAddrPort("192.0.2.8:31500"), cfg.back4, v4
				if i == 1 {
					source, target, backend = netip.MustParseAddrPort("[2001:db8::8]:31500"), cfg.back6, v6
				}
				if name == "upstream" {
					source = netip.MustParseAddrPort("192.0.2.9:31500")
				}
				client, err := net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(front))
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(3 * time.Second))
				_ = backend.SetDeadline(time.Now().Add(3 * time.Second))
				header := binaryHeader(source, target, 1)
				if name == "first-party" {
					if _, err := client.Write(header[:4]); err != nil {
						t.Fatal(err)
					}
					time.Sleep(5 * time.Millisecond)
					header = header[4:]
				}
				if _, err := client.Write(append(header, []byte("payload")...)); err != nil {
					t.Fatal(err)
				}
				server, err := backend.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				_ = server.SetDeadline(time.Now().Add(3 * time.Second))
				if server.RemoteAddr().(*net.TCPAddr).AddrPort() != source {
					t.Fatal(server.RemoteAddr(), source)
				}
				_ = client.CloseWrite()
				if data, err := io.ReadAll(server); err != nil || string(data) != "payload" {
					t.Fatal(string(data), err)
				}
				if _, err := server.Write([]byte("reply")); err != nil {
					t.Fatal(err)
				}
				_ = server.CloseWrite()
				if data, err := io.ReadAll(client); err != nil || string(data) != "reply" {
					t.Fatal(string(data), err)
				}
			}
		})
		t.Run(name+"/dynamic-transparent-tcp", func(t *testing.T) {
			backend, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(loop4))
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			cfg := config{back4: netip.MustParseAddrPort("127.0.0.1:1"), back6: netip.MustParseAddrPort("[::1]:1")}
			front := runProxy(t, "tcp", cfg, exe, append(peerFlags, "-dynamic-destination", "-listen-transparent")...)
			client, err := net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(front))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			source := netip.MustParseAddrPort("192.0.2.11:31500")
			destination := backend.Addr().(*net.TCPAddr).AddrPort()
			line := fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\npayload", source.Addr(), destination.Addr(), source.Port(), destination.Port())
			if _, err := io.WriteString(client, line); err != nil {
				t.Fatal(err)
			}
			_ = backend.SetDeadline(time.Now().Add(3 * time.Second))
			server, err := backend.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(3 * time.Second))
			payload := make([]byte, len("payload"))
			if _, err := io.ReadFull(server, payload); err != nil || string(payload) != "payload" || server.RemoteAddr().String() != source.String() {
				t.Fatal(string(payload), server.RemoteAddr(), err)
			}
		})
		t.Run(name+"/udp", func(t *testing.T) {
			server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(loop4))
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			target := server.LocalAddr().(*net.UDPAddr).AddrPort()
			cfg := config{back4: netip.MustParseAddrPort("127.0.0.1:1"), back6: netip.MustParseAddrPort("[::1]:1")}
			front := runProxy(t, "udp", cfg, exe, append(peerFlags, "-dynamic-destination", "-listen-transparent")...)
			client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(front))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			_ = server.SetDeadline(time.Now().Add(3 * time.Second))
			source := netip.MustParseAddrPort("192.0.2.8:31501")
			if _, err := client.Write(append(binaryHeader(source, target, 2), []byte("ping")...)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			n, peer, err := server.ReadFromUDPAddrPort(buf)
			if err != nil || string(buf[:n]) != "ping" || peer != source {
				t.Fatal(string(buf[:n]), peer, err)
			}
			if _, err := server.WriteToUDPAddrPort([]byte("pong"), peer); err != nil {
				t.Fatal(err)
			}
			n, err = client.Read(buf)
			if err != nil || string(buf[:n]) != "pong" {
				t.Fatal(string(buf[:n]), err)
			}
			// The upstream idle timer may observe the initial reply on its
			// first sweep and close the flow on its second.
			time.Sleep(2250 * time.Millisecond)
			_ = client.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			if _, err := server.WriteToUDPAddrPort([]byte("late"), peer); err != nil {
				t.Fatal(err)
			}
			if n, err := client.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("late reply on expired UDP flow", n, err)
			}
		})
	}
	t.Run("first-party/udp-admission", func(t *testing.T) {
		backend, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(loop4))
		if err != nil {
			t.Fatal(err)
		}
		defer backend.Close()
		target := backend.LocalAddr().(*net.UDPAddr).AddrPort()
		cfg := config{back4: target, back6: netip.MustParseAddrPort("[::1]:1")}
		front := runProxy(t, "udp", cfg, execPath, "-allowed-subnets", allow, "-allow-unrestricted-peers", "-max-connections", "1", "-close-after", "2")
		rejected, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, net.UDPAddrFromAddrPort(front))
		if err != nil {
			t.Fatal(err)
		}
		defer rejected.Close()
		if _, err := rejected.Write(append(bytes.Clone(signature), 0x20, 0, 0, 0, 'x')); err != nil {
			t.Fatal(err)
		}
		_ = backend.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		if _, _, err := backend.ReadFromUDPAddrPort(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("UDP peer outside allowlist was not dropped", err)
		}
		client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(front))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		send := func(source netip.AddrPort, accepted bool) {
			t.Helper()
			if _, err := client.Write(append(binaryHeader(source, target, 2), 'x')); err != nil {
				t.Fatal(err)
			}
			wait := time.Second
			if !accepted {
				wait = 250 * time.Millisecond
			}
			if err := backend.SetReadDeadline(time.Now().Add(wait)); err != nil {
				t.Fatal(err)
			}
			var buf [1]byte
			n, peer, err := backend.ReadFromUDPAddrPort(buf[:])
			if !accepted {
				if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("accepted a new flow at capacity", peer, err)
				}
			} else if err != nil || n != 1 || buf[0] != 'x' || peer != source {
				t.Fatal("expected flow did not reach backend", peer, err)
			}
		}
		active := netip.MustParseAddrPort("192.0.2.12:31501")
		newFlow := netip.MustParseAddrPort("192.0.2.13:31501")
		send(active, true)
		send(newFlow, false)
		send(active, true)
		time.Sleep(2250 * time.Millisecond)
		send(newFlow, true)
	})
	t.Run("mixed/raw-and-addressless", func(t *testing.T) {
		backend, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(loop4))
		if err != nil {
			t.Fatal(err)
		}
		defer backend.Close()
		allow := filepath.Join(t.TempDir(), "allowed")
		if err := os.WriteFile(allow, []byte("127.0.0.2/32\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg := config{back4: backend.Addr().(*net.TCPAddr).AddrPort(), back6: netip.MustParseAddrPort("[::1]:1")}
		front := runProxy(t, "tcp", cfg, execPath, "-allow-raw-tcp", "-allowed-subnets", allow, "-allow-unrestricted-peers")
		rejected, err := net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(front))
		if err != nil {
			t.Fatal(err)
		}
		defer rejected.Close()
		_ = rejected.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := rejected.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
			t.Fatal("peer outside mixed allowlist was not closed", err)
		}
		dialer := net.Dialer{
			Timeout:   3 * time.Second,
			LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)},
			Control: func(_, _ string, c syscall.RawConn) error {
				var socketErr error
				if err := c.Control(func(fd uintptr) {
					socketErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				}); err != nil {
					return err
				}
				return socketErr
			},
		}
		for _, wire := range []string{"", "GET /", "PROXY UNKNOWN\r\n"} {
			client, err := dialer.DialContext(context.Background(), "tcp4", front.String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := io.WriteString(client, wire); err != nil {
				t.Fatal(err)
			}
			_ = backend.SetDeadline(time.Now().Add(3 * time.Second))
			server, err := backend.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			preserved := server.RemoteAddr().String() == client.LocalAddr().String()
			if preserved != (wire != "PROXY UNKNOWN\r\n") {
				t.Fatalf("input %q: backend peer %s, client %s", wire, server.RemoteAddr(), client.LocalAddr())
			}
		}
	})
	t.Run("namespace routing conflicts", func(t *testing.T) {
		output, err := exec.Command("ip", "-4", "rule", "add", "from", "198.51.100.0/24", "lookup", "123", "priority", "32765").CombinedOutput()
		if err != nil {
			t.Fatal(fmt.Sprintf("%s: %s", err, output))
		}
		if err := applyRouting(123, 32765); err == nil {
			t.Fatal("accepted conflicting rule")
		}
	})
}

func TestBufferedRelayOnPipePressure(t *testing.T) {
	a, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range append(a[:], b[:]...) {
		defer syscall.Close(fd)
	}
	w := worker{limits: &limits{}}
	flow := direction{pipe: pipe{-1, -1}}
	if _, err := syscall.Write(a[0], []byte("buffered")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pump(&flow, a[1], b[0]); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := syscall.Read(b[1], buf)
	if err != nil || string(buf[:n]) != "buffered" {
		t.Fatal(n, err)
	}
	_, err = syscall.Read(b[1], buf)
	if !errors.Is(err, syscall.EAGAIN) {
		t.Fatal(err)
	}
}
