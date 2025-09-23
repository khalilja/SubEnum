package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
	"github.com/miekg/dns"
)

const VERSION = "2.0.0"
const BANNER = `
███████╗██╗   ██╗██████╗ ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
██╔════╝██║   ██║██╔══██╗██╔════╝████╗  ██║██║   ██║████╗ ████║
███████╗██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
╚════██║██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
███████║╚██████╔╝██████╔╝███████╗██║ ╚████║╚██████╔╝██║ ╚═╝ ██║
╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝
                                                                
    Advanced Subdomain Enumeration Tool v%s
    Created by XrooT
    github.com/khalilja/subenum
   
`

// Color definitions
var (
	red    = color.New(color.FgRed, color.Bold)
	green  = color.New(color.FgGreen, color.Bold)
	yellow = color.New(color.FgYellow, color.Bold)
	blue   = color.New(color.FgBlue, color.Bold)
	cyan   = color.New(color.FgCyan, color.Bold)
	white  = color.New(color.FgWhite, color.Bold)
	purple = color.New(color.FgMagenta, color.Bold)
)

// Configuration
type Config struct {
	Domain     string
	Wordlist   string
	Output     string
	Threads    int
	Timeout    int
	Verbose    bool
	Silent     bool
	JSON       bool
	ResolveIPs bool
	NoColor    bool
}

// Result structure
type Result struct {
	Subdomain string   `json:"subdomain"`
	IPs       []string `json:"ips"`
	Timestamp string   `json:"timestamp"`
}

// Global variables
var (
	results    = make(map[string]Result)
	resultsMux sync.Mutex
	config     Config
	startTime  time.Time
	totalTried int64
	totalFound int64
)

// Default wordlist
var defaultWordlist = []string{
	"www", "mail", "ftp", "admin", "webmail", "secure", "mx", "ns1", "ns2", "ns3", "test",
	"blog", "forum", "dev", "staging", "demo", "api", "app", "mobile", "m", "shop", "vpn",
	"smtp", "pop", "imap", "exchange", "autodiscover", "portal", "dashboard", "panel",
	"control", "static", "assets", "cdn", "media", "img", "images", "files", "docs",
	"db", "database", "mysql", "postgres", "sql", "mongo", "redis", "backup", "archive",
	"monitor", "monitoring", "logs", "log", "metrics", "stats", "status", "auth", "sso",
	"login", "signin", "signup", "register", "cloud", "aws", "azure", "gcp", "docker",
	"k8s", "jenkins", "ci", "cd", "git", "gitlab", "github", "repo", "-", "_",
}

// DNS resolvers pool
var resolvers = []string{
	"1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53",
	"9.9.9.9:53", "149.112.112.112:53", "208.67.222.222:53", "208.67.220.220:53",
}

func init() {
	rand.Seed(time.Now().UnixNano())
	color.NoColor = false
}

func printBanner() {
	if !config.Silent && !config.NoColor {
		cyan.Printf(BANNER, VERSION)
		fmt.Println(strings.Repeat("═", 65))
	}
}

func validateDomain(domain string) bool {
	if domain == "" {
		return false
	}
	_, err := net.LookupIP(domain)
	return err == nil
}

func loadWordlist(filename string) ([]string, error) {
	if filename == "" {
		return defaultWordlist, nil
	}
	file, err := os.Open(filename)
	if err != nil {
		return defaultWordlist, fmt.Errorf("could not open wordlist file: %v", err)
	}
	defer file.Close()
	var wordlist []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			wordlist = append(wordlist, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return defaultWordlist, fmt.Errorf("error reading wordlist: %v", err)
	}
	return wordlist, nil
}

func getRandomResolver() string {
	return resolvers[rand.Intn(len(resolvers))]
}

func resolveDomain(domain string) ([]string, error) {
	resolver := getRandomResolver()
	c := dns.Client{
		Net:     "udp",
		Timeout: time.Duration(config.Timeout) * time.Second,
	}
	m := dns.Msg{}
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	r, _, err := c.Exchange(&m, resolver)
	if err != nil {
		c.Net = "tcp"
		r, _, err = c.Exchange(&m, resolver)
		if err != nil {
			return nil, err
		}
	}
	var ips []string
	if r != nil {
		for _, ans := range r.Answer {
			if a, ok := ans.(*dns.A); ok {
				ips = append(ips, a.A.String())
			}
		}
	}
	if config.ResolveIPs {
		m.SetQuestion(dns.Fqdn(domain), dns.TypeAAAA)
		c.Net = "udp"
		r, _, err = c.Exchange(&m, resolver)
		if err == nil && r != nil {
			for _, ans := range r.Answer {
				if aaaa, ok := ans.(*dns.AAAA); ok {
					ips = append(ips, aaaa.AAAA.String())
				}
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no records found")
	}
	return ips, nil
}

func checkSubdomain(subdomain string, wg *sync.WaitGroup, sem chan struct{}) {
	defer wg.Done()
	defer func() { <-sem }()

	atomic.AddInt64(&totalTried, 1)

	ips, err := resolveDomain(subdomain)
	if err == nil && len(ips) > 0 {
		resultsMux.Lock()
		results[subdomain] = Result{
			Subdomain: subdomain,
			IPs:       ips,
			Timestamp: time.Now().Format(time.RFC3339),
		}
		resultsMux.Unlock()

		atomic.AddInt64(&totalFound, 1)

		if !config.Silent {
			if config.NoColor {
				fmt.Printf("[+] %s", subdomain)
				if config.Verbose {
					fmt.Printf(" -> %s", strings.Join(ips, ", "))
				}
				fmt.Println()
			} else {
				green.Printf("FOUND: %s", subdomain)
				if config.Verbose {
					fmt.Printf(" -> %s", strings.Join(ips, ", "))
				}
				fmt.Println()
			}
		}
	}
	// The problematic line "progressChan <- 1" has been removed.
}

func progressMonitor(totalSubdomains int, doneChan chan bool) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if !config.Silent && !config.Verbose {
				tried := atomic.LoadInt64(&totalTried)
				found := atomic.LoadInt64(&totalFound)
				elapsed := time.Since(startTime)
				rate := float64(tried) / elapsed.Seconds()

				if tried > 0 {
					blue.Printf("\rProgress: %d/%d checked | %d found | %.1f/sec | %v elapsed",
						tried, totalSubdomains, found, rate, elapsed.Truncate(time.Second))
				}
			}
		case <-doneChan:
			if !config.Silent && !config.Verbose {
				fmt.Printf("\r%s\r", strings.Repeat(" ", 80))
			}
			return
		}
	}
}

func enumerate(domain string) error {
	wordlist, err := loadWordlist(config.Wordlist)
	if err != nil && !config.Silent {
		yellow.Printf("Warning: %v\n", err)
	}

	if !config.Silent {
		blue.Printf("\nTarget: %s\n", domain)
		blue.Printf("Threads: %d\n", config.Threads)
		blue.Printf("Timeout: %ds\n", config.Timeout)
		blue.Printf("Wordlist: %d entries\n", len(wordlist))
		fmt.Println(strings.Repeat("─", 50))
	}

	startTime = time.Now()
	totalSubdomains := len(wordlist)

	doneChan := make(chan bool)
	if !config.Silent && !config.Verbose {
		go progressMonitor(totalSubdomains, doneChan)
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, config.Threads)

	for _, word := range wordlist {
		subdomain := fmt.Sprintf("%s.%s", word, domain)
		wg.Add(1)
		sem <- struct{}{}
		go checkSubdomain(subdomain, &wg, sem)
	}

	wg.Wait()
	if !config.Silent && !config.Verbose {
		doneChan <- true
	}
	return nil
}

func saveResults() error {
	if len(results) == 0 && config.Output == "" {
		return nil
	}

	var sortedResults []Result
	resultsMux.Lock()
	for _, result := range results {
		sortedResults = append(sortedResults, result)
	}
	resultsMux.Unlock()

	sort.Slice(sortedResults, func(i, j int) bool {
		return sortedResults[i].Subdomain < sortedResults[j].Subdomain
	})

	filename := config.Output
	if filename == "" {
		timestamp := time.Now().Format("20060102_150405")
		cleanDomain := strings.ReplaceAll(config.Domain, ".", "_")
		ext := "csv"
		if config.JSON {
			ext = "json"
		}
		filename = fmt.Sprintf("subenum_%s_%s.%s", cleanDomain, timestamp, ext)
	}

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("could not create output file: %v", err)
	}
	defer file.Close()

	if config.JSON {
		output := map[string]interface{}{
			"target":       config.Domain,
			"total_found":  len(sortedResults),
			"total_tried":  totalTried,
			"timestamp":    time.Now().Format(time.RFC3339),
			"duration":     time.Since(startTime).String(),
			"tool_version": VERSION,
			"subdomains":   sortedResults,
		}
		encoder := json.NewEncoder(file)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(output)
	} else {
		writer := csv.NewWriter(file)
		defer writer.Flush()
		writer.Write([]string{"Subdomain", "IP_Addresses", "Timestamp"})
		for _, result := range sortedResults {
			writer.Write([]string{result.Subdomain, strings.Join(result.IPs, " | "), result.Timestamp})
		}
	}

	if err == nil && !config.Silent {
		green.Printf("Results saved to: %s\n", filename)
	}
	return err
}

func printSummary() {
	duration := time.Since(startTime)
	if config.Silent {
		var sortedSubdomains []string
		resultsMux.Lock()
		for subdomain := range results {
			sortedSubdomains = append(sortedSubdomains, subdomain)
		}
		resultsMux.Unlock()
		sort.Strings(sortedSubdomains)
		for _, subdomain := range sortedSubdomains {
			fmt.Println(subdomain)
		}
		return
	}

	fmt.Println(strings.Repeat("═", 60))
	white.Printf("\nENUMERATION COMPLETE\n\n")

	fmt.Printf("Target: %s\n", config.Domain)
	fmt.Printf("Duration: %s\n", duration.Truncate(time.Millisecond))
	fmt.Printf("Checked: %d subdomains\n", totalTried)
	green.Printf("Found: %d subdomains\n\n", len(results))

	if len(results) > 0 {
		fmt.Println("DISCOVERED SUBDOMAINS:")
		fmt.Println(strings.Repeat("─", 35))
		var sortedSubdomains []string
		resultsMux.Lock()
		for subdomain := range results {
			sortedSubdomains = append(sortedSubdomains, subdomain)
		}
		resultsMux.Unlock()

		sort.Strings(sortedSubdomains)
		for _, subdomain := range sortedSubdomains {
			if config.Verbose {
				fmt.Printf("- %s -> %s\n", subdomain, strings.Join(results[subdomain].IPs, ", "))
			} else {
				fmt.Printf("- %s\n", subdomain)
			}
		}
	} else {
		red.Printf("No subdomains found\n")
	}

	if duration.Seconds() > 0 {
		rate := float64(totalTried) / duration.Seconds()
		fmt.Printf("\nSpeed: %.2f subdomains/second\n", rate)
	}
	fmt.Println()
}

func main() {
	flag.StringVar(&config.Domain, "d", "", "Target domain (required)")
	flag.StringVar(&config.Wordlist, "w", "", "Wordlist file (optional)")
	flag.StringVar(&config.Output, "o", "", "Output file (auto-generated if not specified)")
	flag.IntVar(&config.Threads, "t", 100, "Number of concurrent threads (1-1000)")
	flag.IntVar(&config.Timeout, "timeout", 5, "DNS resolution timeout in seconds (1-30)")
	flag.BoolVar(&config.Verbose, "v", false, "Verbose output (show IP addresses)")
	flag.BoolVar(&config.Silent, "s", false, "Silent mode (only output found subdomains)")
	flag.BoolVar(&config.JSON, "json", false, "Output in JSON format (default: CSV)")
	flag.BoolVar(&config.ResolveIPs, "resolve", true, "Resolve IPv6 addresses")
	flag.BoolVar(&config.NoColor, "no-color", false, "Disable colored output")
	flag.Usage = func() {
		printBanner()
		fmt.Printf("Usage: %s -d <domain> [options]\n\n", os.Args[0])
		fmt.Println("Options:")
		flag.PrintDefaults()
	}
	flag.Parse()

	if config.Domain == "" {
		printBanner()
		red.Println("Error: Target domain is required. Use -d <domain>")
		os.Exit(1)
	}

	config.Domain = strings.ToLower(strings.TrimSpace(config.Domain))
	config.Domain = strings.TrimPrefix(config.Domain, "http://")
	config.Domain = strings.TrimPrefix(config.Domain, "https://")

	if !validateDomain(config.Domain) {
		red.Printf("Error: Invalid or unreachable domain: %s\n", config.Domain)
		os.Exit(1)
	}

	if config.NoColor {
		color.NoColor = true
	}

	if !config.Silent {
		printBanner()
	}

	if err := enumerate(config.Domain); err != nil {
		red.Printf("Error during enumeration: %v\n", err)
		os.Exit(1)
	}

	printSummary()

	if err := saveResults(); err != nil {
		red.Printf("Error saving results: %v\n", err)
	}
}
