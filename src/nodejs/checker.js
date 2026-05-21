const axios = require('axios');
const { parse } = require('tldts');
const cheerio = require('cheerio');
const https = require('https');
const tls = require('tls');

class PhishingChecker {
    constructor() {
        this.axiosInstance = axios.create({
            timeout: 10000,
            maxRedirects: 10,
            validateStatus: function (status) {
                return status >= 200 && status < 400; // default
            }
        });
    }

    async check(initialUrl) {
        const result = {
            initial_url: initialUrl,
            final_url: null,
            redirect_chain: [],
            domain_info: {
                full_domain: null,
                root_domain: null,
                is_homograph: false
            },
            ssl_info: {
                has_ssl: false,
                is_valid: false,
                issuer: null,
                is_free_ca: false
            },
            whois_info: {
                domain_age_days: null
            },
            reputation: {
                provider: "Google Safe Browsing (Mock)",
                is_flagged: false,
                details: []
            },
            search_index: {
                provider: "DuckDuckGo",
                is_indexed: false
            },
            content_analysis: {
                suspicious_keywords_found: 0,
                has_login_form: false
            },
            decision: {
                status: "unknown",
                reason: ""
            }
        };

        try {
            // 1. Redirect Tracing
            const redirectData = await this.traceRedirects(initialUrl);
            result.final_url = redirectData.finalUrl;
            result.redirect_chain = redirectData.chain;

            // 2. URL Parsing & Homograph Detection
            const parsedUrl = new URL(result.final_url);
            const fullDomain = parsedUrl.hostname;
            const tldInfo = parse(fullDomain);
            
            result.domain_info.full_domain = fullDomain;
            result.domain_info.root_domain = tldInfo.domain;
            result.domain_info.is_homograph = this.checkHomograph(fullDomain);

            // 3. SSL/TLS Certificate Check
            if (parsedUrl.protocol === 'https:') {
                const sslData = await this.checkSSL(fullDomain);
                result.ssl_info = sslData;
            }

            // 4. Domain Age (WHOIS) Check - Mocked for simplicity without external API key
            result.whois_info.domain_age_days = this.mockWhois(result.domain_info.root_domain);

            // 5. Reputation Checking - Mocked
            result.reputation.is_flagged = this.mockReputationCheck(fullDomain);

            // 6. Search Engine Verification
            result.search_index.is_indexed = await this.checkSearchIndex(fullDomain);

            // 7. Page Content Analysis
            if (redirectData.html) {
                const contentData = this.analyzeContent(redirectData.html);
                result.content_analysis = contentData;
            }

            // 8. Decision Engine
            this.makeDecision(result);

        } catch (error) {
            result.decision.status = "error";
            result.decision.reason = `Failed to process URL: ${error.message}`;
        }

        return result;
    }

    async traceRedirects(url) {
        const chain = [url];
        let currentUrl = url;
        let html = null;

        try {
            // We use a custom interceptor to catch redirects if we want to build the chain manually,
            // but axios handles it. To get the chain, we can inspect the request object.
            const response = await this.axiosInstance.get(url);
            
            if (response.request && response.request.res && response.request.res.responseUrl) {
                 // In Node.js axios, response.request.res.responseUrl might not always be available depending on adapter.
                 // A more robust way is to track it manually, but for simplicity we'll use the final URL.
                 currentUrl = response.request.res.responseUrl || response.config.url;
            } else {
                 currentUrl = response.config.url;
            }
            
            // If it redirected, add to chain (simplified)
            if (currentUrl !== url) {
                chain.push(currentUrl);
            }
            html = response.data;

        } catch (error) {
            throw new Error(`Tracing failed: ${error.message}`);
        }

        return { finalUrl: currentUrl, chain: chain, html: html };
    }

    checkHomograph(domain) {
        // Basic check for punycode
        return domain.includes('xn--');
    }

    async checkSSL(hostname) {
        return new Promise((resolve) => {
            const options = {
                host: hostname,
                port: 443,
                method: 'GET',
                rejectUnauthorized: false // We want to inspect it even if invalid
            };

            const req = https.request(options, (res) => {
                const cert = res.socket.getPeerCertificate();
                if (!cert || Object.keys(cert).length === 0) {
                    resolve({ has_ssl: false, is_valid: false, issuer: null, is_free_ca: false });
                    return;
                }

                const issuer = cert.issuer ? cert.issuer.O : 'Unknown';
                const isFreeCA = issuer && (issuer.includes("Let's Encrypt") || issuer.includes("ZeroSSL") || issuer.includes("Cloudflare"));
                const isValid = res.socket.authorized;

                resolve({
                    has_ssl: true,
                    is_valid: isValid,
                    issuer: issuer,
                    is_free_ca: isFreeCA
                });
            });

            req.on('error', () => {
                resolve({ has_ssl: false, is_valid: false, issuer: null, is_free_ca: false });
            });

            req.end();
        });
    }

    mockWhois(domain) {
        // Mocking domain age. In a real app, use a WHOIS API.
        if (domain.includes('suspicious')) return 5;
        return 365;
    }

    mockReputationCheck(domain) {
        // Mocking reputation.
        const badDomains = ['malicious.com', 'phishing.net'];
        return badDomains.includes(domain);
    }

    async checkSearchIndex(domain) {
        // Check if Google API keys are provided
        const googleApiKey = process.env.GOOGLE_API_KEY;
        const googleCx = process.env.GOOGLE_CX;

        if (googleApiKey && googleCx) {
            try {
                const response = await this.axiosInstance.get(`https://www.googleapis.com/customsearch/v1`, {
                    params: {
                        key: googleApiKey,
                        cx: googleCx,
                        q: `site:${domain}`
                    }
                });
                const results = response.data.items ? response.data.items.length : 0;
                return results > 0;
            } catch (error) {
                console.error("Google Search API error, falling back to DuckDuckGo:", error.message);
                // Fallback to DuckDuckGo
            }
        }

        try {
            // Simple DuckDuckGo HTML search to see if domain appears
            const response = await this.axiosInstance.get(`https://html.duckduckgo.com/html/?q=site:${domain}`);
            const $ = cheerio.load(response.data);
            const results = $('.result__url').length;
            return results > 0;
        } catch (error) {
            return false;
        }
    }

    analyzeContent(html) {
        if (typeof html !== 'string') return { suspicious_keywords_found: 0, has_login_form: false };
        
        const $ = cheerio.load(html);
        const text = $('body').text().toLowerCase();
        
        const keywords = ['login', 'verify your account', 'password', 'update your billing', 'urgent'];
        let foundCount = 0;
        
        keywords.forEach(kw => {
            if (text.includes(kw)) foundCount++;
        });

        const hasLoginForm = $('input[type="password"]').length > 0;

        return {
            suspicious_keywords_found: foundCount,
            has_login_form: hasLoginForm
        };
    }

    makeDecision(result) {
        const isFlagged = result.reputation.is_flagged;
        const isHomograph = result.domain_info.is_homograph;
        const hasLoginForm = result.content_analysis.has_login_form;
        const isNewDomain = result.whois_info.domain_age_days !== null && result.whois_info.domain_age_days < 30;
        const isFreeSSL = result.ssl_info.is_free_ca;
        const isIndexed = result.search_index.is_indexed;
        const hasSuspiciousKeywords = result.content_analysis.suspicious_keywords_found > 0;

        if (isFlagged || (isHomograph && hasLoginForm)) {
            result.decision.status = "malicious";
            result.decision.reason = "Domain is flagged by reputation engine or is a homograph attack with a login form.";
        } else if (isNewDomain || (isFreeSSL && !isIndexed && hasSuspiciousKeywords)) {
            result.decision.status = "suspicious";
            result.decision.reason = "Domain exhibits suspicious characteristics (e.g., very new, or uses free SSL, is not indexed, and contains suspicious keywords).";
        } else {
            result.decision.status = "safe";
            result.decision.reason = "Domain appears safe based on current heuristics.";
        }
    }
}

// Example usage
async function run() {
    const checker = new PhishingChecker();
    const urlToTest = process.argv[2] || 'https://example.com';
    const result = await checker.check(urlToTest);
    console.log(JSON.stringify(result, null, 2));
}

if (require.main === module) {
    run();
}

module.exports = PhishingChecker;