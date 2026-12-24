package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var defaultPorts = "21,22,80,135,139,443,445,3306,3389,8080,8443"

// Per-probe diagnostic counters (written from many goroutines -> atomic).
var (
	cntOpen    int64 // SYN-ACK -> host up, port open
	cntRefused int64 // RST     -> host up, port closed
	cntTimeout int64 // silence/drop -> filtered or host down
	cntEMFILE  int64 // "too many open files" -> LOCAL fd exhaustion (bad!)
	cntEADDR   int64 // "cannot assign requested address" -> ephemeral exhaustion
	cntOther   int64 // anything else
)

func parsePorts(s string) []int {
	var ports []int
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil {
			ports = append(ports, n)
		}
	}
	return ports
}

func cloneIP(ip net.IP) net.IP {
	c := make(net.IP, len(ip))
	copy(c, ip)
	return c
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// expandCIDR -> usable host IPs (drops network & broadcast for ranges > 2 addrs)
func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []string
	for cur := cloneIP(ip.Mask(ipnet.Mask)); ipnet.Contains(cur); inc(cur) {
		ips = append(ips, cur.String())
	}
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1] // skip .0 network & .255 broadcast
	}
	return ips, nil
}

// classifyErr buckets a failed dial so we can report WHY a host looked down.
func classifyErr(err error) {
	s := err.Error()
	switch {
	case strings.Contains(s, "too many open files"):
		atomic.AddInt64(&cntEMFILE, 1)
	case strings.Contains(s, "cannot assign requested address"):
		atomic.AddInt64(&cntEADDR, 1)
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline exceeded"):
		atomic.AddInt64(&cntTimeout, 1)
	default:
		atomic.AddInt64(&cntOther, 1)
	}
}

// alive if ANY probed port is OPEN (SYN-ACK) or CLOSED (RST = host responded)
func hostAlive(ip string, ports []int, timeout time.Duration) bool {
	for _, p := range ports {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), timeout)
		if err == nil {
			conn.Close()
			atomic.AddInt64(&cntOpen, 1)
			return true // open
		}
		if strings.Contains(err.Error(), "refused") {
			atomic.AddInt64(&cntRefused, 1)
			return true // RST -> up, port closed
		}
		classifyErr(err) // timeout / fd / ephemeral / other -> try next port
	}
	return false
}

func bytesLess(a, b net.IP) bool {
	a, b = a.To16(), b.To16()
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// raiseFdLimit bumps this process's soft RLIMIT_NOFILE up to the hard limit so
// high worker counts do not hit fd exhaustion. host_discovery is a TOP-LEVEL
// tool (run directly, like scan_import.py), so it raises its own limit — unlike
// portscan, which is a child and inherits the limit. Raising soft up to hard
// needs no root. Returns the resulting soft (usable) and hard limits.
func raiseFdLimit() (soft, hard uint64) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, 0
	}
	if rl.Cur < rl.Max {
		rl.Cur = rl.Max
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
		_ = syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) // re-read (kernel may clamp)
	}
	return rl.Cur, rl.Max
}

// reorderArgs moves flag tokens ahead of positional ones so flags work in ANY
// position, e.g. `host_discovery 10.0.0.0/20 -workers 1000` behaves the same as
// `host_discovery -workers 1000 10.0.0.0/20`. Go's flag package otherwise stops
// at the first non-flag and silently ignores a trailing flag.
func reorderArgs(argv []string) []string {
	takesValue := map[string]bool{
		"-ports": true, "--ports": true,
		"-timeout": true, "--timeout": true,
		"-workers": true, "--workers": true,
		"-o": true, "--o": true,
	}
	var flags, pos []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && takesValue[a] && i+1 < len(argv) {
				flags = append(flags, argv[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func main() {
	portsFlag := flag.String("ports", defaultPorts, "comma-separated TCP ports to probe")
	timeoutMs := flag.Int("timeout", 800, "per-connection timeout (ms)")
	workers := flag.Int("workers", 256, "max concurrent probes")
	outFile := flag.String("o", "live_hosts.txt", "output file for live hosts (overwritten each run; empty = stdout only)")

	// Flags accepted in any position (before or after the CIDR).
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: host_discovery [-ports ...] [-timeout ms] [-workers N] <CIDR>")
		fmt.Fprintln(os.Stderr, "   e.g. host_discovery 10.200.171.0/24")
		fmt.Fprintln(os.Stderr, "        host_discovery 10.0.0.0/16 -workers 1500   (flags anywhere)")
	}
	_ = flag.CommandLine.Parse(reorderArgs(os.Args[1:]))

	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

	cidr := flag.Arg(0)
	ips, err := expandCIDR(cidr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[!] invalid CIDR:", err)
		os.Exit(1)
	}
	ports := parsePorts(*portsFlag)
	timeout := time.Duration(*timeoutMs) * time.Millisecond

	// Top-level tool: raise our own fd limit so -workers can go high without
	// fd exhaustion (this is what makes a big sweep fast). Then warn if the
	// worker count still exceeds the limit.
	softFd, hardFd := raiseFdLimit()
	if softFd > 0 && uint64(*workers) > softFd {
		fmt.Fprintf(os.Stderr,
			"[!] WARNING: workers=%d exceeds fd limit (soft=%d, hard=%d).\n"+
				"    Hosts MAY be missed (fd exhaustion). Lower -workers to <= %d.\n",
			*workers, softFd, hardFd, softFd)
	}

	fmt.Fprintf(os.Stderr,
		"[*] Discovering in %s (%d candidates, ports %s, timeout %dms, workers %d, fd %d)...\n",
		cidr, len(ips), *portsFlag, *timeoutMs, *workers, softFd)

	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, *workers)
	var live []string
	start := time.Now()

	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			if hostAlive(h, ports, timeout) {
				mu.Lock()
				live = append(live, h)
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	sort.Slice(live, func(i, j int) bool {
		return bytesLess(net.ParseIP(live[i]), net.ParseIP(live[j]))
	})
	for _, h := range live {
		fmt.Println(h) // clean stdout (still pipeable)
	}

	// Auto-write the live hosts to a file (overwritten each run) so the pipeline
	// is one step: `host_discovery ...` then `scan_import.py -iL live_hosts.txt`.
	// Set -o "" to disable and use stdout only.
	if *outFile != "" {
		content := ""
		if len(live) > 0 {
			content = strings.Join(live, "\n") + "\n"
		}
		if err := os.WriteFile(*outFile, []byte(content), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "[!] could not write %s: %v\n", *outFile, err)
		} else {
			fmt.Fprintf(os.Stderr, "[+] wrote %d host(s) -> %s\n", len(live), *outFile)
		}
	}

	// --- Diagnostics: WHY did hosts look up / down? ---
	emfile := atomic.LoadInt64(&cntEMFILE)
	eaddr := atomic.LoadInt64(&cntEADDR)
	fmt.Fprintf(os.Stderr,
		"[i] probes: open=%d refused/RST=%d timeout=%d emfile=%d eaddr=%d other=%d\n",
		atomic.LoadInt64(&cntOpen), atomic.LoadInt64(&cntRefused),
		atomic.LoadInt64(&cntTimeout), emfile, eaddr, atomic.LoadInt64(&cntOther))
	if emfile > 0 {
		fmt.Fprintf(os.Stderr,
			"[!] fd EXHAUSTION: %d x 'too many open files'. RESULTS UNRELIABLE —\n"+
				"    live hosts were likely MISSED. Lower -workers, or raise 'ulimit -n'.\n", emfile)
	}
	if eaddr > 0 {
		fmt.Fprintf(os.Stderr,
			"[!] EPHEMERAL PORT EXHAUSTION: %d x 'cannot assign requested address'.\n"+
				"    Lower -workers, or widen net.ipv4.ip_local_port_range.\n", eaddr)
	}

	fmt.Fprintf(os.Stderr, "[+] %d/%d hosts alive in %s\n",
		len(live), len(ips), time.Since(start).Round(time.Millisecond))
} 
