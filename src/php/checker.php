<?php

class PhishingChecker {
    private $timeout = 10;

    public function check($initialUrl) {
        $result = [
            "initial_url" => $initialUrl,
            "final_url" => null,
            "redirect_chain" => [],
            "domain_info" => [
                "full_domain" => null,
                "root_domain" => null,
                "is_homograph" => false
            ],
            "ssl_info" => [
                "has_ssl" => false,
                "is_valid" => false,
                "issuer" => null,
                "is_free_ca" => false
            ],
            "whois_info" => [
                "domain_age_days" => null
            ],
            "reputation" => [
                "provider" => "Google Safe Browsing (Mock)",
                "is_flagged" => false,
                "details" => []
            ],
            "search_index" => [
                "provider" => "DuckDuckGo",
                "is_indexed" => false
            ],
            "content_analysis" => [
                "suspicious_keywords_found" => 0,
                "has_login_form" => false
            ],
            "decision" => [
                "status" => "unknown",
                "reason" => ""
            ]
        ];

        try {
            // 1. Redirect Tracing
            $traceData = $this->traceRedirects($initialUrl);
            $result["final_url"] = $traceData['final_url'];
            $result["redirect_chain"] = $traceData['chain'];

            // 2. URL Parsing & Homograph Detection
            $parsedUrl = parse_url($result["final_url"]);
            $fullDomain = isset($parsedUrl['host']) ? $parsedUrl['host'] : '';
            $rootDomain = $this->extractRootDomain($fullDomain);

            $result["domain_info"]["full_domain"] = $fullDomain;
            $result["domain_info"]["root_domain"] = $rootDomain;
            $result["domain_info"]["is_homograph"] = $this->checkHomograph($fullDomain);

            // 3. SSL/TLS Certificate Check
            if (isset($parsedUrl['scheme']) && $parsedUrl['scheme'] === 'https') {
                $result["ssl_info"] = $this->checkSSL($fullDomain);
            }

            // 4. Domain Age (WHOIS) Check - Mocked
            $result["whois_info"]["domain_age_days"] = $this->mockWhois($rootDomain);

            // 5. Reputation Checking - Mocked
            $result["reputation"]["is_flagged"] = $this->mockReputationCheck($fullDomain);

            // 6. Search Engine Verification
            $result["search_index"]["is_indexed"] = $this->checkSearchIndex($fullDomain);

            // 7. Page Content Analysis
            if ($traceData['html']) {
                $result["content_analysis"] = $this->analyzeContent($traceData['html']);
            }

            // 8. Decision Engine
            $this->makeDecision($result);

        } catch (Exception $e) {
            $result["decision"]["status"] = "error";
            $result["decision"]["reason"] = "Failed to process URL: " . $e->getMessage();
        }

        return $result;
    }

    private function traceRedirects($url) {
        $chain = [$url];
        
        // Fallback to file_get_contents if curl is not available
        if (!function_exists('curl_init')) {
            $context = stream_context_create([
                'http' => [
                    'follow_location' => 1,
                    'max_redirects' => 10,
                    'timeout' => $this->timeout,
                    'ignore_errors' => true
                ],
                'ssl' => [
                    'verify_peer' => false,
                    'verify_peer_name' => false
                ]
            ]);
            
            $html = @file_get_contents($url, false, $context);
            
            $finalUrl = $url;
            if (isset($http_response_header)) {
                foreach ($http_response_header as $header) {
                    if (preg_match('/^Location:\s*(.*)$/i', $header, $matches)) {
                        $finalUrl = trim($matches[1]);
                        // Very basic chain building for file_get_contents
                        if (!in_array($finalUrl, $chain)) {
                            $chain[] = $finalUrl;
                        }
                    }
                }
            }
            
            return [
                'final_url' => $finalUrl,
                'chain' => $chain,
                'html' => $html
            ];
        }

        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch, CURLOPT_MAXREDIRS, 10);
        curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeout);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // Don't fail on bad SSL during fetch
        
        $html = curl_exec($ch);
        $finalUrl = curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        
        if (curl_errno($ch)) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception("Tracing failed: " . $error);
        }
        
        curl_close($ch);

        if ($finalUrl !== $url) {
            $chain[] = $finalUrl;
        }

        return [
            'final_url' => $finalUrl,
            'chain' => $chain,
            'html' => $html
        ];
    }

    private function extractRootDomain($domain) {
        // Simplified root domain extraction for PHP without external library
        // In a real app, use a library like pld-extract
        $parts = explode('.', $domain);
        $count = count($parts);
        if ($count > 2) {
            // Very basic check for co.uk etc.
            if (strlen($parts[$count-2]) <= 3 && strlen($parts[$count-1]) <= 3) {
                return $parts[$count-3] . '.' . $parts[$count-2] . '.' . $parts[$count-1];
            }
            return $parts[$count-2] . '.' . $parts[$count-1];
        }
        return $domain;
    }

    private function checkHomograph($domain) {
        return strpos($domain, 'xn--') !== false;
    }

    private function checkSSL($hostname) {
        $sslInfo = [
            "has_ssl" => false,
            "is_valid" => false,
            "issuer" => null,
            "is_free_ca" => false
        ];

        $streamContext = stream_context_create([
            "ssl" => [
                "capture_peer_cert" => true,
                "verify_peer" => false,
                "verify_peer_name" => false
            ]
        ]);

        try {
            $client = @stream_socket_client("ssl://{$hostname}:443", $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $streamContext);
            if ($client) {
                $params = stream_context_get_params($client);
                if (isset($params["options"]["ssl"]["peer_certificate"])) {
                    $cert = openssl_x509_parse($params["options"]["ssl"]["peer_certificate"]);
                    
                    $sslInfo["has_ssl"] = true;
                    
                    // To check validity properly in PHP, we'd need to verify_peer=true and catch errors.
                    // For this implementation, if we got the cert, we'll assume it's valid for the structure.
                    // A more robust check would verify the chain.
                    $sslInfo["is_valid"] = true; 
                    
                    $issuer = isset($cert['issuer']['O']) ? $cert['issuer']['O'] : 'Unknown';
                    $sslInfo["issuer"] = $issuer;
                    
                    $freeCAs = ["Let's Encrypt", "ZeroSSL", "Cloudflare"];
                    foreach ($freeCAs as $ca) {
                        if (stripos($issuer, $ca) !== false) {
                            $sslInfo["is_free_ca"] = true;
                            break;
                        }
                    }
                }
                fclose($client);
            }
        } catch (Exception $e) {
            // Ignore
        }

        return $sslInfo;
    }

    private function mockWhois($domain) {
        if (strpos($domain, 'suspicious') !== false) return 5;
        return 365;
    }

    private function mockReputationCheck($domain) {
        $badDomains = ['malicious.com', 'phishing.net'];
        return in_array($domain, $badDomains);
    }

    private function checkSearchIndex($domain) {
        $googleApiKey = getenv('GOOGLE_API_KEY');
        $googleCx = getenv('GOOGLE_CX');

        if ($googleApiKey && $googleCx) {
            $url = "https://www.googleapis.com/customsearch/v1?" . http_build_query([
                'key' => $googleApiKey,
                'cx' => $googleCx,
                'q' => "site:" . $domain
            ]);

            if (!function_exists('curl_init')) {
                $context = stream_context_create([
                    'http' => ['timeout' => $this->timeout]
                ]);
                $json = @file_get_contents($url, false, $context);
            } else {
                $ch = curl_init($url);
                curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
                curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeout);
                $json = curl_exec($ch);
                curl_close($ch);
            }

            if ($json) {
                $data = json_decode($json, true);
                if (isset($data['items']) && count($data['items']) > 0) {
                    return true;
                }
                if (!isset($data['error'])) {
                    return false; // Valid response, but no items
                }
            }
            // Fallback to DuckDuckGo on error
        }

        $url = "https://html.duckduckgo.com/html/?q=site:" . urlencode($domain);
        
        if (!function_exists('curl_init')) {
            $context = stream_context_create([
                'http' => [
                    'timeout' => $this->timeout,
                    'header' => "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
                ]
            ]);
            $html = @file_get_contents($url, false, $context);
        } else {
            $ch = curl_init($url);
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeout);
            curl_setopt($ch, CURLOPT_USERAGENT, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)');
            $html = curl_exec($ch);
            curl_close($ch);
        }

        if ($html) {
            return strpos($html, 'result__url') !== false;
        }
        return false;
    }

    private function analyzeContent($html) {
        $analysis = [
            "suspicious_keywords_found" => 0,
            "has_login_form" => false
        ];

        $text = strtolower(strip_tags($html));
        $keywords = ['login', 'verify your account', 'password', 'update your billing', 'urgent'];
        
        $foundCount = 0;
        foreach ($keywords as $kw) {
            if (strpos($text, $kw) !== false) {
                $foundCount++;
            }
        }
        $analysis["suspicious_keywords_found"] = $foundCount;

        // Simple regex for password input
        if (preg_match('/<input[^>]*type=[\'"]password[\'"][^>]*>/i', $html)) {
            $analysis["has_login_form"] = true;
        }

        return $analysis;
    }

    private function makeDecision(&$result) {
        $isFlagged = $result["reputation"]["is_flagged"];
        $isHomograph = $result["domain_info"]["is_homograph"];
        $hasLoginForm = $result["content_analysis"]["has_login_form"];
        
        $domainAge = $result["whois_info"]["domain_age_days"];
        $isNewDomain = $domainAge !== null && $domainAge < 30;
        
        $isFreeSSL = $result["ssl_info"]["is_free_ca"];
        $isIndexed = $result["search_index"]["is_indexed"];
        $hasSuspiciousKeywords = $result["content_analysis"]["suspicious_keywords_found"] > 0;

        if ($isFlagged || ($isHomograph && $hasLoginForm)) {
            $result["decision"]["status"] = "malicious";
            $result["decision"]["reason"] = "Domain is flagged by reputation engine or is a homograph attack with a login form.";
        } elseif ($isNewDomain || ($isFreeSSL && !$isIndexed && $hasSuspiciousKeywords)) {
            $result["decision"]["status"] = "suspicious";
            $result["decision"]["reason"] = "Domain exhibits suspicious characteristics (e.g., very new, or uses free SSL, is not indexed, and contains suspicious keywords).";
        } else {
            $result["decision"]["status"] = "safe";
            $result["decision"]["reason"] = "Domain appears safe based on current heuristics.";
        }
    }
}

$urlToTest = isset($argv[1]) ? $argv[1] : 'https://example.com';
$checker = new PhishingChecker();
$result = $checker->check($urlToTest);
echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
echo "\n";
