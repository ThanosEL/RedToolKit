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

// Tunables — gentle defaults, used for the curated / small scans.
// Large ranges (full scans) switch to a faster, more reliable profile
// automatically in applyProfile().
//
// Precedence (lowest -> highest):
//   auto profile  <  env vars  <  command-line flags
//
// Env vars : PORTSCAN_WORKERS, PORTSCAN_RATE, PORTSCAN_TIMEOUT_MS, PORTSCAN_RETRIES
// Flags    : -workers, -timeout, -retries, -rate   (must come BEFORE the target)
var (
	workers      = 150
	dialTimeout  = 500 * time.Millisecond
	retries      = 0
	probesPerSec = 300 // caps send rate regardless of worker count (0 = unlimited)
)

// Command-line flags. Sentinel defaults (0 / -1) mean "not set — keep the
// auto profile / env value". They are applied AFTER applyProfile() so an
// explicit flag always wins.
var (
	flagWorkers = flag.Int("workers", 0, "concurrent workers (0 = auto profile)")
	flagTimeout = flag.Int("timeout", 0, "dial timeout in ms (0 = auto profile)")
	flagRetries = flag.Int("retries", -1, "retries per timed-out port (-1 = auto profile)")
	flagRate    = flag.Int("rate", -1, "probes per second, 0 = unlimited (-1 = auto profile)")
)

// Per-probe diagnostic counters (written from many workers -> atomic).
var (
	cntRefused int64 // RST  -> port closed (normal)
	cntTimeout int64 // silence/drop -> filtered (normal)
	cntEMFILE  int64 // "too many open files" -> LOCAL fd exhaustion (bad!)
	cntEADDR   int64 // "cannot assign requested address" -> ephemeral exhaustion
	cntOther   int64 // anything else
)

// largeScanThreshold — above this many ports we treat it as a full/large scan
// and switch to the fast profile.
const largeScanThreshold = 2000

// defaultPorts — curated common + AD/Windows + web + db + remote-mgmt set,
// used when NO explicit port range is given. Unlike a sequential 1-1024 sweep,
// this INCLUDES the high ports where key services live (RDP 3389, WinRM
// 5985/5986, MSSQL 1433, MySQL 3306, web 8080/8443, AD Web Services 9389,
// RPC 47001/49152+), so workstations and web hosts are not missed.
var defaultPorts = []int{
	21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445,
	464, 465, 587, 593, 636, 993, 995, 1433, 2049, 3268, 3269, 3306,
	3389, 5432, 5900, 5985, 5986, 8000, 8080, 8443, 8888, 9200, 9389,
	11211, 27017, 47001, 49152, 49153, 49154, 49155,
}

// applyProfile switches to the fast+reliable profile for large scans,
// then applies any env-var overrides on top.
func applyProfile(nPorts int) {
	if nPorts > largeScanThreshold {
		// Fast + reliable profile for full / large ranges.
		//   - more workers        -> higher concurrency
		//   - unlimited feed rate -> no artificial 300/s feed bottleneck
		//   - longer timeout      -> fewer false negatives over lossy VPN
		//   - 1 retry             -> re-check a port that timed out once
		workers = 600
		dialTimeout = 700 * time.Millisecond
		retries = 1
		probesPerSec = 0
	}

	// Optional manual overrides (env).
	if v := os.Getenv("PORTSCAN_WORKERS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			workers = n
		}
	}
	if v := os.Getenv("PORTSCAN_RATE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			probesPerSec = n
		}
	}
	if v := os.Getenv("PORTSCAN_TIMEOUT_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			dialTimeout = time.Duration(n) * time.Millisecond
		}
	}
	if v := os.Getenv("PORTSCAN_RETRIES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			retries = n
		}
	}
}

// checkFdLimit reads the current RLIMIT_NOFILE (soft/hard) so we can WARN when
// the worker count exceeds it. It does NOT modify the limit — raising
// `ulimit -n` is left to the operator (see README). Returns soft (usable) and
// hard limits.
func checkFdLimit() (soft, hard uint64) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, 0
	}
	return rl.Cur, rl.Max
}

// classifyErr buckets a failed dial so we can report WHY ports came back closed.
func classifyErr(err error) {
	s := err.Error()
	switch {
	case strings.Contains(s, "too many open files"):
		atomic.AddInt64(&cntEMFILE, 1)
	case strings.Contains(s, "cannot assign requested address"):
		atomic.AddInt64(&cntEADDR, 1)
	case strings.Contains(s, "connection refused"):
		atomic.AddInt64(&cntRefused, 1)
	case strings.Contains(s, "timeout"), strings.Contains(s, "i/o timeout"),
		strings.Contains(s, "deadline exceeded"):
		atomic.AddInt64(&cntTimeout, 1)
	default:
		atomic.AddInt64(&cntOther, 1)
	}
}

// tryConnect attempts one TCP connect. Returns true if the port is open.
func tryConnect(target string, port int) bool {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, dialTimeout)
	if err != nil {
		classifyErr(err)
		return false
	}
	conn.Close()
	return true
}

// worker probes each port from the jobs channel, retrying timed-out ports.
func worker(target string, jobs <-chan int, results chan<- int, wg *sync.WaitGroup) {
	defer wg.Done()
	for p := range jobs {
		for attempt := 0; attempt <= retries; attempt++ {
			if tryConnect(target, p) {
				results <- p
				break // open — no need to retry
			}
		}
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: portscan [flags] <target> [start_port] [end_port]")
	fmt.Fprintln(os.Stderr, "  no range -> curated common/AD port set (includes high ports)")
	fmt.Fprintln(os.Stderr, "  range    -> e.g. portscan <target> 1 65535   (full, fast profile)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Flags (override the auto profile; must come BEFORE the target):")
	flag.PrintDefaults()
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Env (lower precedence than flags):")
	fmt.Fprintln(os.Stderr, "  PORTSCAN_WORKERS, PORTSCAN_RATE, PORTSCAN_TIMEOUT_MS, PORTSCAN_RETRIES")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Examples:")
	fmt.Fprintln(os.Stderr, "  portscan 10.0.130.208                       # curated ports")
	fmt.Fprintln(os.Stderr, "  portscan 10.0.130.208 1 65535               # full, auto fast profile")
	fmt.Fprintln(os.Stderr, "  portscan -workers 2000 -timeout 800 10.0.130.208 1 65535")
}

// reorderArgs moves flag tokens ahead of positional ones so that flags work
// in ANY position, e.g. `portscan 10.0.0.1 1 65535 -workers 6000` behaves the
// same as `portscan -workers 6000 10.0.0.1 1 65535`. Go's flag package stops
// at the first non-flag argument, so without this a trailing flag is silently
// ignored.
func reorderArgs(argv []string) []string {
	// Flags that consume the FOLLOWING token as their value (space form).
	takesValue := map[string]bool{
		"-workers": true, "--workers": true,
		"-timeout": true, "--timeout": true,
		"-retries": true, "--retries": true,
		"-rate": true, "--rate": true,
	}
	var flags, pos []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			// `-flag value` form (no '='): pull in the next token as the value.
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
	// --- Parse flags (accepted in any position), then positional args ---
	flag.Usage = usage
	_ = flag.CommandLine.Parse(reorderArgs(os.Args[1:]))
	args := flag.Args()
	if len(args) < 1 {
		usage()
		os.Exit(1)
	}
	target := args[0]

	// Build the port list: an explicit range if given, else the curated default.
	var ports []int
	var label string

	if len(args) >= 2 {
		start, end := 1, 1024
		var err error
		if start, err = strconv.Atoi(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "[!] Invalid start port.")
			os.Exit(1)
		}
		if len(args) >= 3 {
			if end, err = strconv.Atoi(args[2]); err != nil {
				fmt.Fprintln(os.Stderr, "[!] Invalid end port.")
				os.Exit(1)
			}
		}
		if start < 1 || end > 65535 || start > end {
			fmt.Fprintln(os.Stderr, "[!] Invalid port range.")
			os.Exit(1)
		}
		for p := start; p <= end; p++ {
			ports = append(ports, p)
		}
		label = fmt.Sprintf("ports %d-%d", start, end)
	} else {
		ports = defaultPorts
		label = fmt.Sprintf("%d curated common/AD ports", len(ports))
	}

	// Pick the right profile (fast for large ranges) + env overrides ...
	applyProfile(len(ports))
	// ... then explicit flags win over everything.
	if *flagWorkers > 0 {
		workers = *flagWorkers
	}
	if *flagTimeout > 0 {
		dialTimeout = time.Duration(*flagTimeout) * time.Millisecond
	}
	if *flagRetries >= 0 {
		retries = *flagRetries
	}
	if *flagRate >= 0 {
		probesPerSec = *flagRate
	}

	// Check (do NOT modify) the OS fd limit, and warn if it is below the worker
	// count. Raising `ulimit -n` is the operator's job — see README.
	softFd, hardFd := checkFdLimit()
	if softFd > 0 && uint64(workers) > softFd {
		fmt.Fprintf(os.Stderr,
			"[!] WARNING: workers=%d exceeds fd limit (soft=%d, hard=%d).\n"+
				"    Open ports MAY be missed (fd exhaustion). Either lower -workers to <= %d,\n"+
				"    or raise the limit first:  ulimit -n %d   (see README).\n",
			workers, softFd, hardFd, softFd, workers)
	}

	rateStr := "unlimited"
	if probesPerSec > 0 {
		rateStr = fmt.Sprintf("%d/s", probesPerSec)
	}
	// Progress goes to stderr so it doesn't pollute the port list on stdout.
	fmt.Fprintf(os.Stderr,
		"[*] Scanning %s (%s, workers=%d, rate=%s, timeout=%v, retries=%d, fd=%d) ...\n",
		target, label, workers, rateStr, dialTimeout, retries, softFd)

	jobs := make(chan int)
	results := make(chan int)
	var openPorts []int

	// --- Start workers ---
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go worker(target, jobs, results, &wg)
	}

	// --- Feed jobs (rate-limited if probesPerSec > 0) ---
	go func() {
		var tick <-chan time.Time
		if probesPerSec > 0 {
			t := time.NewTicker(time.Second / time.Duration(probesPerSec))
			defer t.Stop()
			tick = t.C
		}
		for _, p := range ports {
			if tick != nil {
				<-tick
			}
			jobs <- p
		}
		close(jobs)
	}()

	// --- Close results once all workers are done ---
	go func() {
		wg.Wait()
		close(results)
	}()

	// --- Collect open ports ---
	for p := range results {
		openPorts = append(openPorts, p)
	}

	sort.Ints(openPorts)

	// --- Diagnostics: WHY did ports come back the way they did? ---
	emfile := atomic.LoadInt64(&cntEMFILE)
	eaddr := atomic.LoadInt64(&cntEADDR)
	refused := atomic.LoadInt64(&cntRefused)
	timeout := atomic.LoadInt64(&cntTimeout)
	other := atomic.LoadInt64(&cntOther)
	fmt.Fprintf(os.Stderr,
		"[i] probes: open=%d refused/closed=%d timeout/filtered=%d emfile=%d eaddr=%d other=%d\n",
		len(openPorts), refused, timeout, emfile, eaddr, other)

	// Loud, specific warnings for the two self-inflicted failure modes.
	if emfile > 0 {
		fmt.Fprintf(os.Stderr,
			"[!] fd EXHAUSTION: %d x 'too many open files'. RESULTS UNRELIABLE —\n"+
				"    open ports were almost certainly MISSED. Fix: lower -workers (<= fd),\n"+
				"    or raise 'ulimit -n', then re-scan.\n", emfile)
	}
	if eaddr > 0 {
		fmt.Fprintf(os.Stderr,
			"[!] EPHEMERAL PORT EXHAUSTION: %d x 'cannot assign requested address'.\n"+
				"    Lower -workers/-rate, or widen net.ipv4.ip_local_port_range.\n", eaddr)
	}

	// --- Output: comma-separated on stdout (the part other tools read) ---
	if len(openPorts) == 0 {
		if emfile > 0 {
			fmt.Fprintln(os.Stderr, "[!] No open ports found — but fd exhaustion hit. This is LIKELY a false negative, not a dead host.")
		} else {
			fmt.Fprintln(os.Stderr, "[!] No open ports found.")
		}
		return
	}

	strs := make([]string, len(openPorts))
	for i, p := range openPorts {
		strs[i] = strconv.Itoa(p)
	}
	fmt.Fprintf(os.Stderr, "[+] Found %d open port(s).\n", len(openPorts))
	fmt.Println(strings.Join(strs, ",")) // stdout: e.g. 22,80,443
} 
