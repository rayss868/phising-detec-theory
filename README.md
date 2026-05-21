<div align="center">

![Phishing Link Checker Banner](assets/banner.png)

# 🎣 Phishing Link Checker

[![Node.js](https://img.shields.io/badge/Node.js-43853D?style=for-the-badge&logo=node.js&logoColor=white)](src/nodejs)
[![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](src/python)
[![PHP](https://img.shields.io/badge/PHP-777BB4?style=for-the-badge&logo=php&logoColor=white)](src/php)
[![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)](src/go)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

*A comprehensive, multi-language security tool for analyzing and detecting malicious URLs.*

</div>

---

## 📖 Overview

**Phishing Link Checker** is a robust security utility implemented identically across four major programming languages: **Node.js**, **Python**, **PHP**, and **Go**. It provides a sequential security pipeline to evaluate URLs and determine if they are `safe`, `suspicious`, or `malicious`.

This project serves as both a practical security tool and a comparative study of how different languages handle network requests, HTML parsing, and asynchronous operations.

### ✨ Key Features
- 🔄 **Redirect Tracing:** Follows HTTP redirects to uncover the true destination URL.
- 🕵️ **Homograph Detection:** Identifies punycode and visually similar domain spoofing.
- 🔒 **SSL/TLS Verification:** Analyzes certificate validity, issuer, and flags free CAs often abused by phishers.
- 🌐 **Search Engine Verification:** Integrates with **Google Custom Search API** (with DuckDuckGo fallback) to verify domain legitimacy and digital footprint.
- 📝 **Content Heuristics:** Scans HTML for suspicious keywords and login forms.
- 🧠 **Decision Engine:** Synthesizes all data points into a final, structured JSON verdict.

---

## 🏗️ System Architecture

The following Mermaid diagram illustrates the sequential pipeline used by all four language implementations.

```mermaid
graph TD
    A[Input URL] --> B(1. Redirect Tracing)
    B --> C{Final URL Found?}
    C -- Yes --> D(2. URL Parsing & Homograph Check)
    C -- No --> Z[Error Status]
    
    D --> E(3. SSL/TLS Check)
    D --> F(4. WHOIS / Domain Age)
    D --> G(5. Reputation API)
    
    D --> H{Google API Keys Set?}
    H -- Yes --> I(6a. Google Custom Search API)
    H -- No --> J(6b. DuckDuckGo Fallback)
    
    I --> K(7. Page Content Analysis)
    J --> K
    
    L((8. Decision Engine))
    E --> L
    F --> L
    G --> L
    K --> L
    
    L --> M{Verdict}
    M -- Safe --> N["✅ Safe JSON"]
    M -- Suspicious --> O["⚠️ Suspicious JSON"]
    M -- Malicious --> P["🚨 Malicious JSON"]
    
    style A fill:#f9f,stroke:#333,stroke-width:2px
    style L fill:#ff9,stroke:#333,stroke-width:2px
    style N fill:#dfd,stroke:#333,stroke-width:2px
    style O fill:#ffd,stroke:#333,stroke-width:2px
    style P fill:#fdd,stroke:#333,stroke-width:2px
```

---

## 🚀 Getting Started

### Prerequisites: Google Custom Search API (Free Tier)
To achieve the highest accuracy for domain indexing checks, this tool integrates with the Google Custom Search API. **Google provides a generous Free Tier of 100 search queries per day**, which is perfect for development and light usage.

If these keys are not provided, the tool will automatically fall back to scraping DuckDuckGo.

#### How to get your Free API Keys:
1. **Get the API Key (`GOOGLE_API_KEY`):**
   - Go to the [Google Cloud Console](https://console.cloud.google.com/).
   - Create a new project or select an existing one.
   - Navigate to **APIs & Services > Library**.
   - Search for **"Custom Search API"** and click **Enable**.
   - Go to **APIs & Services > Credentials**.
   - Click **Create Credentials > API Key**. Copy this key.

2. **Get the Search Engine ID (`GOOGLE_CX`):**
   - Go to the [Programmable Search Engine Control Panel](https://programmablesearchengine.google.com/controlpanel/all).
   - Click **Add** to create a new search engine.
   - Name your search engine (e.g., "Phishing Checker").
   - Under "What to search?", select **"Search the entire web"**.
   - Click **Create**.
   - On the next page, copy the **Search engine ID** (this is your `CX` value).

#### Setting Environment Variables:

**Linux/macOS:**
```bash
export GOOGLE_API_KEY="your_api_key_here"
export GOOGLE_CX="your_cx_id_here"
```

**Windows (CMD):**
```cmd
set GOOGLE_API_KEY=your_api_key_here
set GOOGLE_CX=your_cx_id_here
```

---

### 🟢 Node.js Implementation

**Setup:**
```bash
cd src/nodejs
npm install
```

**Usage:**
```bash
node checker.js https://example.com
```

---

### 🐍 Python Implementation

**Setup:**
```bash
cd src/python
python -m venv venv
source venv/Scripts/activate  # On Windows
# source venv/bin/activate    # On Linux/macOS
pip install -r requirements.txt # Or install manually: pip install requests beautifulsoup4 tldextract
```

**Usage:**
```bash
python checker.py https://example.com
```

---

### 🐘 PHP Implementation

**Setup:**
Ensure you have PHP installed with the `curl` and `openssl` extensions enabled.

**Usage:**
```bash
cd src/php
php checker.php https://example.com
```

---

### 🐹 Go Implementation

**Setup:**
```bash
cd src/go
go mod tidy
```

**Usage:**
```bash
go run checker.go https://example.com
```

---

## 📊 Output Format

All implementations return an identical, structured JSON response designed for easy integration into other systems or AI agents.

```json
{
  "initial_url": "http://bit.ly/suspicious-link",
  "final_url": "https://xn--g00gle-93d.com/login",
  "redirect_chain": [
    "http://bit.ly/suspicious-link",
    "https://xn--g00gle-93d.com/login"
  ],
  "domain_info": {
    "full_domain": "xn--g00gle-93d.com",
    "root_domain": "xn--g00gle-93d.com",
    "is_homograph": true
  },
  "ssl_info": {
    "has_ssl": true,
    "is_valid": true,
    "issuer": "Let's Encrypt",
    "is_free_ca": true
  },
  "whois_info": {
    "domain_age_days": 2
  },
  "reputation": {
    "provider": "Google Safe Browsing (Mock)",
    "is_flagged": false,
    "details": []
  },
  "search_index": {
    "provider": "Google Custom Search",
    "is_indexed": false
  },
  "content_analysis": {
    "suspicious_keywords_found": 2,
    "has_login_form": true
  },
  "decision": {
    "status": "malicious",
    "reason": "Domain is flagged by reputation engine or is a homograph attack with a login form."
  }
}
```

---

## 🤖 AI Context & Abstraction

For AI agents and LLMs interacting with this repository:
- **Modularity:** Each language implementation is self-contained within its respective directory under `src/`.
- **Parity:** The core logic (`traceRedirects`, `checkSSL`, `checkSearchIndex`, `analyzeContent`, `makeDecision`) is mirrored across all languages to ensure output consistency.
- **Extensibility:** The `mockWhois` and `mockReputationCheck` functions are designed as stubs. They can be easily replaced with actual API calls (e.g., VirusTotal, WhoisXML) by modifying the respective methods in any language.
- **Error Handling:** Network failures or missing API keys do not crash the pipeline; they gracefully degrade (e.g., falling back to DuckDuckGo or returning `false` for indexing).

---
<div align="center">
<i>Built with security and cross-language consistency in mind.</i>
</div>