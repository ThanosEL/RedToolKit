package main

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tuning — lite settings for CTF targets.
const (
	workers     = 150                     // max parallel probes
	dialTimeout = 500 * time.Millisecond // per-attempt connect timeout
	retries     = 0                      // extra attempts for a port that looks closed
)

// probesPerSec caps the send rate regardless of worker count (0 = unlimited).
// It is a var (not a const) so that the 0 case doesn't hit a compile-time
// division by zero.
var probesPerSec = 300

// tryConnect attempts one TCP connect. Returns true if the port is open.
func tryConnect(target string, port int) bool {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, dialTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// worker probes each port from the jobs channel, retrying closed-looking ports.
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

func main() {
	// --- Parse arguments ---
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: portscan <target> [start_port] [end_port]")
		os.Exit(1)
	}
	target := os.Args[1]

	start, end := 1, 1024 // defaults
	var err error
	if len(os.Args) >= 3 {
		if start, err = strconv.Atoi(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "[!] Invalid start port.")
			os.Exit(1)
		}
	}
	if len(os.Args) >= 4 {
		if end, err = strconv.Atoi(os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, "[!] Invalid end port.")
			os.Exit(1)
		}
	}
	if start < 1 || end > 65535 || start > end {
		fmt.Fprintln(os.Stderr, "[!] Invalid port range.")
		os.Exit(1)
	}

	// Progress goes to stderr so it doesn't pollute the port list on stdout.
	fmt.Fprintf(os.Stderr, "[*] Scanning %s ports %d-%d (workers=%d, rate=%d/s) ...\n",
		target, start, end, workers, probesPerSec)

	jobs := make(chan int)
	results := make(chan int)
	var openPorts []int

	// --- Start workers ---
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go worker(target, jobs, results, &wg)
	}

	// --- Feed jobs (rate-limited) ---
	go func() {
		var tick <-chan time.Time
		if probesPerSec > 0 {
			t := time.NewTicker(time.Second / time.Duration(probesPerSec))
			defer t.Stop()
			tick = t.C
		}
		for p := start; p <= end; p++ {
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

	// --- Output: comma-separated on stdout (the part other tools read) ---
	if len(openPorts) == 0 {
		fmt.Fprintln(os.Stderr, "[!] No open ports found.")
		return
	}

	strs := make([]string, len(openPorts))
	for i, p := range openPorts {
		strs[i] = strconv.Itoa(p)
	}
	fmt.Fprintf(os.Stderr, "[+] Found %d open port(s).\n", len(openPorts))
	fmt.Println(strings.Join(strs, ",")) // stdout: e.g. 22,80,443
}