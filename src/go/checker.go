package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

type DomainInfo struct {
	FullDomain  string `json:"full_domain"`
	RootDomain  string `json:"root_domain"`
	IsHomograph bool   `json:"is_homograph"`
}

type SSLInfo struct {
	HasSSL   bool   `json:"has_ssl"`
	IsValid  bool   `json:"is_valid"`
	Issuer   string `json:"issuer"`
	IsFreeCA bool   `json:"is_free_ca"`
}

type WhoisInfo struct {
	DomainAgeDays *int `json:"domain_age_days"`
}

type Reputation struct {
	Provider  string   `json:"provider"`
	IsFlagged bool     `json:"is_flagged"`
	Details   []string `json:"details"`
}

type SearchIndex struct {
	Provider  string `json:"provider"`
	IsIndexed bool   `json:"is_indexed"`
}

type ContentAnalysis struct {
	SuspiciousKeywordsFound int  `json:"suspicious_keywords_found"`
	HasLoginForm            bool `json:"has_login_form"`
}

type Decision struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type Result struct {
	InitialURL      string          `json:"initial_url"`
	FinalURL        string          `json:"final_url"`
	RedirectChain   []string        `json:"redirect_chain"`
	DomainInfo      DomainInfo      `json:"domain_info"`
	SSLInfo         SSLInfo         `json:"ssl_info"`
	WhoisInfo       WhoisInfo       `json:"whois_info"`
	Reputation      Reputation      `json:"reputation"`
	SearchIndex     SearchIndex     `json:"search_index"`
	ContentAnalysis ContentAnalysis `json:"content_analysis"`
	Decision        Decision        `json:"decision"`
}

type PhishingChecker struct {
	client *http.Client
}

func NewPhishingChecker() *PhishingChecker {
	return &PhishingChecker{
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

func (pc *PhishingChecker) Check(initialURL string) Result {
	res := Result{
		InitialURL:    initialURL,
		RedirectChain: []string{},
		DomainInfo:    DomainInfo{},
		SSLInfo:       SSLInfo{},
		WhoisInfo:     WhoisInfo{},
		Reputation: Reputation{
			Provider: "Google Safe Browsing (Mock)",
			Details:  []string{},
		},
		SearchIndex: SearchIndex{
			Provider: "DuckDuckGo",
		},
		ContentAnalysis: ContentAnalysis{},
		Decision: Decision{
			Status: "unknown",
		},
	}

	// 1. Redirect Tracing
	finalURL, chain, htmlContent, err := pc.traceRedirects(initialURL)
	if err != nil {
		res.Decision.Status = "error"
		res.Decision.Reason = fmt.Sprintf("Failed to process URL: %v", err)
		return res
	}
	res.FinalURL = finalURL
	res.RedirectChain = chain

	// 2. URL Parsing & Homograph Detection
	parsedURL, err := url.Parse(finalURL)
	if err == nil {
		fullDomain := parsedURL.Hostname()
		rootDomain, _ := publicsuffix.EffectiveTLDPlusOne(fullDomain)

		res.DomainInfo.FullDomain = fullDomain
		res.DomainInfo.RootDomain = rootDomain
		res.DomainInfo.IsHomograph = strings.Contains(fullDomain, "xn--")

		// 3. SSL/TLS Certificate Check
		if parsedURL.Scheme == "https" {
			res.SSLInfo = pc.checkSSL(fullDomain)
		}

		// 4. Domain Age (WHOIS) Check - Mocked
		age := pc.mockWhois(rootDomain)
		res.WhoisInfo.DomainAgeDays = &age

		// 5. Reputation Checking - Mocked
		res.Reputation.IsFlagged = pc.mockReputationCheck(fullDomain)

		// 6. Search Engine Verification
		res.SearchIndex.IsIndexed = pc.checkSearchIndex(fullDomain)
	}

	// 7. Page Content Analysis
	if htmlContent != "" {
		res.ContentAnalysis = pc.analyzeContent(htmlContent)
	}

	// 8. Decision Engine
	pc.makeDecision(&res)

	return res
}

func (pc *PhishingChecker) traceRedirects(initialURL string) (string, []string, string, error) {
	chain := []string{initialURL}
	
	// Custom client to track redirects
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			chain = append(chain, req.URL.String())
			return nil
		},
	}

	resp, err := client.Get(initialURL)
	if err != nil {
		return "", nil, "", err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)
	htmlContent := string(bodyBytes)
	
	finalURL := resp.Request.URL.String()
	if len(chain) == 0 || chain[len(chain)-1] != finalURL {
		if finalURL != initialURL {
			chain = append(chain, finalURL)
		}
	}

	return finalURL, chain, htmlContent, nil
}

func (pc *PhishingChecker) checkSSL(hostname string) SSLInfo {
	info := SSLInfo{}
	
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", hostname+":443", &tls.Config{
		InsecureSkipVerify: true,
	})
	
	if err != nil {
		return info
	}
	defer conn.Close()

	info.HasSSL = true
	
	// In Go, if we use InsecureSkipVerify, we have to manually verify to check validity.
	// For this mock, we'll assume it's valid if we got a cert.
	info.IsValid = true 

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) > 0 {
		issuer := certs[0].Issuer.Organization
		if len(issuer) > 0 {
			info.Issuer = issuer[0]
			
			freeCAs := []string{"Let's Encrypt", "ZeroSSL", "Cloudflare"}
			for _, ca := range freeCAs {
				if strings.Contains(info.Issuer, ca) {
					info.IsFreeCA = true
					break
				}
			}
		} else {
			info.Issuer = "Unknown"
		}
	}

	return info
}

func (pc *PhishingChecker) mockWhois(domain string) int {
	if strings.Contains(domain, "suspicious") {
		return 5
	}
	return 365
}

func (pc *PhishingChecker) mockReputationCheck(domain string) bool {
	badDomains := []string{"malicious.com", "phishing.net"}
	for _, d := range badDomains {
		if d == domain {
			return true
		}
	}
	return false
}

func (pc *PhishingChecker) checkSearchIndex(domain string) bool {
	googleAPIKey := os.Getenv("GOOGLE_API_KEY")
	googleCX := os.Getenv("GOOGLE_CX")

	if googleAPIKey != "" && googleCX != "" {
		reqURL := fmt.Sprintf("https://www.googleapis.com/customsearch/v1?key=%s&cx=%s&q=site:%s", 
			url.QueryEscape(googleAPIKey), url.QueryEscape(googleCX), url.QueryEscape(domain))
		
		req, _ := http.NewRequest("GET", reqURL, nil)
		resp, err := pc.client.Do(req)
		
		if err == nil {
			defer resp.Body.Close()
			var data map[string]interface{}
			if err := json.NewDecoder(resp.Body).Decode(&data); err == nil {
				if items, ok := data["items"].([]interface{}); ok && len(items) > 0 {
					return true
				}
				if _, hasError := data["error"]; !hasError {
					return false
				}
			}
		}
		fmt.Println("Google Search API error, falling back to DuckDuckGo")
	}

	reqURL := "https://html.duckduckgo.com/html/?q=site:" + url.QueryEscape(domain)
	req, _ := http.NewRequest("GET", reqURL, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	
	resp, err := pc.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)
	htmlStr := string(bodyBytes)
	
	return strings.Contains(htmlStr, "result__url")
}

func (pc *PhishingChecker) analyzeContent(htmlContent string) ContentAnalysis {
	analysis := ContentAnalysis{}
	
	lowerHTML := strings.ToLower(htmlContent)
	
	keywords := []string{"login", "verify your account", "password", "update your billing", "urgent"}
	for _, kw := range keywords {
		if strings.Contains(lowerHTML, kw) {
			analysis.SuspiciousKeywordsFound++
		}
	}

	// Simple check for password input
	if strings.Contains(lowerHTML, "type=\"password\"") || strings.Contains(lowerHTML, "type='password'") {
		analysis.HasLoginForm = true
	}

	return analysis
}

func (pc *PhishingChecker) makeDecision(result *Result) {
	isFlagged := result.Reputation.IsFlagged
	isHomograph := result.DomainInfo.IsHomograph
	hasLoginForm := result.ContentAnalysis.HasLoginForm
	
	isNewDomain := false
	if result.WhoisInfo.DomainAgeDays != nil && *result.WhoisInfo.DomainAgeDays < 30 {
		isNewDomain = true
	}
	
	isFreeSSL := result.SSLInfo.IsFreeCA
	isIndexed := result.SearchIndex.IsIndexed
	hasSuspiciousKeywords := result.ContentAnalysis.SuspiciousKeywordsFound > 0

	if isFlagged || (isHomograph && hasLoginForm) {
		result.Decision.Status = "malicious"
		result.Decision.Reason = "Domain is flagged by reputation engine or is a homograph attack with a login form."
	} else if isNewDomain || (isFreeSSL && !isIndexed && hasSuspiciousKeywords) {
		result.Decision.Status = "suspicious"
		result.Decision.Reason = "Domain exhibits suspicious characteristics (e.g., very new, or uses free SSL, is not indexed, and contains suspicious keywords)."
	} else {
		result.Decision.Status = "safe"
		result.Decision.Reason = "Domain appears safe based on current heuristics."
	}
}

func main() {
	urlToTest := "https://example.com"
	if len(os.Args) > 1 {
		urlToTest = os.Args[1]
	}

	checker := NewPhishingChecker()
	result := checker.Check(urlToTest)

	jsonBytes, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(jsonBytes))
}