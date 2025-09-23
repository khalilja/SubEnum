package main

import (
	"bufio"
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
	"github.com/miekg/dns"
)

const VERSION = "2.3.3" // Version updated for new format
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
)

// Configuration
type Config struct {
	Domain        string
	Wordlist      string
	Output        string
	OutputTXT     bool
	Threads       int
	Timeout       int
	Verbose       bool
	Silent        bool
	JSON          bool
	NoColor       bool
	wildcardIPs   map[string]bool
	wildcardMutex sync.RWMutex
}

// Result structure
type Result struct {
	Subdomain string              `json:"subdomain"`
	Records   map[string][]string `json:"records"`
	Timestamp string              `json:"timestamp"`
}

type CrtShEntry struct {
	NameValue string `json:"name_value"`
}

var (
	results    = make(map[string]Result)
	resultsMux sync.Mutex
	config     Config
	startTime  time.Time
	totalTried int64
	totalFound int64
)

var defaultWordlist = []string{"www", "mail", "ftp", "admin", "webmail", "secure", "mx", "ns1", "ns2", "test", "blog", "dev"}
var resolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

func init() {
	seed, _ := rand.Int(rand.Reader, big.NewInt(time.Now().UnixNano()))
	_ = seed
}

func queryDnsRecords(domain string) (map[string][]string, error) {
	records := make(map[string][]string)
	queryTypes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX}
	client := new(dns.Client)
	client.Timeout = time.Duration(config.Timeout) * time.Second

	uniqueRecords := make(map[string]map[string]bool)
	uniqueRecords["A"] = make(map[string]bool)
	uniqueRecords["AAAA"] = make(map[string]bool)
	uniqueRecords["CNAME"] = make(map[string]bool)
	uniqueRecords["MX"] = make(map[string]bool)

	for _, qType := range queryTypes {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(domain), qType)
		msg.RecursionDesired = true

		r, _, err := client.Exchange(msg, resolvers[0])
		if err != nil || r == nil || r.Rcode != dns.RcodeSuccess {
			continue
		}

		for _, ans := range r.Answer {
			switch rec := ans.(type) {
			case *dns.A:
				uniqueRecords["A"][rec.A.String()] = true
			case *dns.AAAA:
				uniqueRecords["AAAA"][rec.AAAA.String()] = true
			case *dns.CNAME:
				uniqueRecords["CNAME"][rec.Target] = true
			case *dns.MX:
				uniqueRecords["MX"][rec.Mx] = true
			}
		}
	}

	for recType, recMap := range uniqueRecords {
		for rec, _ := range recMap {
			records[recType] = append(records[recType], rec)
		}
	}

	if len(records) == 0 {
		return nil, fmt.Errorf("no records found")
	}
	return records, nil
}

func searchCrtSh(domain string) []string {
	if !config.Silent {
		blue.Println("[-] Searching Certificate Transparency logs (crt.sh)...")
	}
	url := fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", domain)
	resp, err := http.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil
	}
	var entries []CrtShEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil
	}
	foundSubdomains := make(map[string]bool)
	for _, entry := range entries {
		names := strings.Split(entry.NameValue, "\n")
		for _, name := range names {
			cleanName := strings.TrimPrefix(name, "*.")
			if cleanName == domain || strings.HasSuffix(cleanName, "."+domain) {
				foundSubdomains[cleanName] = true
			}
		}
	}
	var subdomains []string
	for sub := range foundSubdomains {
		subdomains = append(subdomains, sub)
	}
	if !config.Silent {
		green.Printf("[-] Found %d unique subdomains from certificate logs.\n", len(subdomains))
	}
	return subdomains
}

func printBanner() {
	if !config.Silent && !config.NoColor {
		cyan.Printf(BANNER, VERSION)
	}
}

func validateDomain(domain string) bool {
	_, err := net.LookupIP(domain)
	return err == nil
}

func loadWordlist(filename string) ([]string, error) {
	if filename == "" {
		return defaultWordlist, nil
	}
	file, err := os.Open(filename)
	if err != nil {
		return defaultWordlist, err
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
	return wordlist, scanner.Err()
}

func detectWildcard(domain string) {
	config.wildcardIPs = make(map[string]bool)
	randomBytes := make([]byte, 16)
	_, _ = rand.Read(randomBytes)
	randomSubdomain := fmt.Sprintf("%x.%s", randomBytes, domain)

	records, err := queryDnsRecords(randomSubdomain)
	if err == nil {
		ips := append(records["A"], records["AAAA"]...)
		if len(ips) > 0 {
			if !config.Silent {
				yellow.Printf("[!] Wildcard DNS detected for *.%s. IPs: %s\n", domain, strings.Join(ips, ", "))
			}
			config.wildcardMutex.Lock()
			for _, ip := range ips {
				config.wildcardIPs[ip] = true
			}
			config.wildcardMutex.Unlock()
		}
	}
}

func isWildcardResult(records map[string][]string) bool {
	config.wildcardMutex.RLock()
	defer config.wildcardMutex.RUnlock()
	if len(config.wildcardIPs) == 0 {
		return false
	}
	ips := append(records["A"], records["AAAA"]...)
	for _, ip := range ips {
		if config.wildcardIPs[ip] {
			return true
		}
	}
	return false
}

func checkSubdomain(subdomain string, wg *sync.WaitGroup, sem chan struct{}) {
	defer wg.Done()
	defer func() { <-sem }()
	atomic.AddInt64(&totalTried, 1)

	records, err := queryDnsRecords(subdomain)
	if err == nil && !isWildcardResult(records) {
		resultsMux.Lock()
		results[subdomain] = Result{
			Subdomain: subdomain,
			Records:   records,
			Timestamp: time.Now().Format(time.RFC3339),
		}
		resultsMux.Unlock()
		atomic.AddInt64(&totalFound, 1)

		if !config.Silent {
			ips := append(records["A"], records["AAAA"]...)
			cname := records["CNAME"]
			green.Printf("FOUND: %s", subdomain)
			if len(ips) > 0 {
				fmt.Printf(" [A: %s]", strings.Join(ips, ", "))
			}
			if len(cname) > 0 {
				fmt.Printf(" [CNAME: %s]", strings.Join(cname, ", "))
			}
			fmt.Println()
		}
	}
}

func progressMonitor(totalSubdomains int, doneChan chan bool) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !config.Silent && !config.Verbose {
				tried, found := atomic.LoadInt64(&totalTried), atomic.LoadInt64(&totalFound)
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
	detectWildcard(domain)

	candidates := make(map[string]bool)
	for _, sub := range searchCrtSh(domain) {
		candidates[sub] = true
	}
	wordlist, _ := loadWordlist(config.Wordlist)
	for _, word := range wordlist {
		candidates[fmt.Sprintf("%s.%s", word, domain)] = true
	}

	var finalCandidates []string
	for sub := range candidates {
		finalCandidates = append(finalCandidates, sub)
	}

	if !config.Silent {
		blue.Printf("\nTarget: %s\n", domain)
		blue.Printf("Total unique subdomains to check: %d\n", len(finalCandidates))
		fmt.Println(strings.Repeat("─", 50))
	}

	startTime = time.Now()
	totalToResolve := len(finalCandidates)
	doneChan := make(chan bool)
	if !config.Silent && !config.Verbose {
		go progressMonitor(totalToResolve, doneChan)
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, config.Threads)
	for _, subdomain := range finalCandidates {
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

// --- saveResults function updated for new TXT format ---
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
	sort.Slice(sortedResults, func(i, j int) bool { return sortedResults[i].Subdomain < sortedResults[j].Subdomain })

	filename := config.Output
	if filename == "" {
		date := time.Now().Format("02_01_2006")
		ext := "csv"
		if config.JSON {
			ext = "json"
		} else if config.OutputTXT {
			ext = "txt"
		}
		filename = fmt.Sprintf("%s_%s.%s", config.Domain, date, ext)
	}

	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	if config.JSON {
		encoder := json.NewEncoder(file)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(sortedResults)
	} else if config.OutputTXT {
		// New TXT output logic
		var lines []string
		lines = append(lines, "Subdomain,IPv4,CNAME") // Add a header row
		for _, result := range sortedResults {
			var ipv4, cname string
			if len(result.Records["A"]) > 0 {
				ipv4 = result.Records["A"][0] // Get the first IPv4 address
			}
			if len(result.Records["CNAME"]) > 0 {
				cname = result.Records["CNAME"][0] // Get the first CNAME
			}
			if ipv4 != "" || cname != "" {
				lines = append(lines, fmt.Sprintf("%s,%s,%s", result.Subdomain, ipv4, cname))
			}
		}
		_, err = file.WriteString(strings.Join(lines, "\n"))
	} else { // CSV is default
		writer := csv.NewWriter(file)
		defer writer.Flush()
		writer.Write([]string{"Subdomain", "A/AAAA Records", "CNAME Records", "MX Records"})
		for _, result := range sortedResults {
			ips := append(result.Records["A"], result.Records["AAAA"]...)
			cnames := result.Records["CNAME"]
			mxs := result.Records["MX"]
			writer.Write([]string{result.Subdomain, strings.Join(ips, " | "), strings.Join(cnames, " | "), strings.Join(mxs, " | ")})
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
		for sub := range results {
			sortedSubdomains = append(sortedSubdomains, sub)
		}
		resultsMux.Unlock()
		sort.Strings(sortedSubdomains)
		for _, sub := range sortedSubdomains {
			fmt.Println(sub)
		}
		return
	}

	fmt.Println(strings.Repeat("═", 60))
	white.Printf("\nENUMERATION COMPLETE\n\n")

	fmt.Printf("Target: %s\n", config.Domain)
	fmt.Printf("Duration: %s\n", duration.Truncate(time.Millisecond))
	fmt.Printf("Checked: %d subdomains\n", totalTried)
	green.Printf("Found: %d subdomains\n\n", totalFound)

	if totalFound > 0 {
		fmt.Println("DISCOVERED SUBDOMAINS:")
		var sortedSubs []string
		resultsMux.Lock()
		for sub := range results {
			sortedSubs = append(sortedSubs, sub)
		}
		resultsMux.Unlock()
		sort.Strings(sortedSubs)
		for _, sub := range sortedSubs {
			result := results[sub]
			ips := append(result.Records["A"], result.Records["AAAA"]...)
			cname := result.Records["CNAME"]
			fmt.Printf("- %s", sub)
			if len(ips) > 0 {
				fmt.Printf(" [A: %s]", strings.Join(ips, ", "))
			}
			if len(cname) > 0 {
				fmt.Printf(" [CNAME: %s]", strings.Join(cname, ", "))
			}
			fmt.Println()
		}
	} else {
		red.Printf("No subdomains found\n")
	}
	fmt.Println()
}

func main() {
	flag.StringVar(&config.Domain, "d", "", "Target domain (required)")
	flag.StringVar(&config.Wordlist, "w", "", "Wordlist file")
	flag.StringVar(&config.Output, "o", "", "Output file name")
	flag.BoolVar(&config.OutputTXT, "ot", false, "Output in TXT format (Subdomain,IPv4,CNAME)")
	flag.IntVar(&config.Threads, "t", 100, "Number of concurrent threads")
	flag.IntVar(&config.Timeout, "timeout", 5, "DNS timeout in seconds")
	flag.BoolVar(&config.Verbose, "v", false, "Verbose output (shows full DNS records)")
	flag.BoolVar(&config.Silent, "s", false, "Silent mode")
	flag.BoolVar(&config.JSON, "json", false, "Output in JSON format")
	flag.BoolVar(&config.NoColor, "no-color", false, "Disable colored output")
	flag.Usage = func() {
		printBanner()
		flag.PrintDefaults()
	}
	flag.Parse()

	if config.Domain == "" {
		flag.Usage()
		os.Exit(1)
	}
	if config.NoColor {
		color.NoColor = true
	}
	if !config.Silent {
		printBanner()
	}
	if err := enumerate(config.Domain); err != nil {
		red.Printf("\nError during enumeration: %v\n", err)
		os.Exit(1)
	}
	printSummary()
	if err := saveResults(); err != nil {
		red.Printf("Error saving results: %v\n", err)
	}
}
