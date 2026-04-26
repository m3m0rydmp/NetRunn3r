# NetRunn3r

A modular reconnaissance pipeline for automated web application mapping and vulnerability discovery. Designed for methodical asset tracking and high-concurrency scanning.

## Core Capabilities

*   **Streaming Workflow:** Asynchronous asset discovery. Performs crawling and probing in parallel to reduce idle time.
*   **Delta Tracking:** Maintains a persistent history in `~/.recon_history` to identify and alert only on new subdomains discovered between runs.
*   **WAF Adaptation:** Integrated `wafw00f` analysis to automatically throttle request rates and thread counts upon detection.
*   **Secret Extraction:** Automated Javascript analysis using `nuclei` and `trufflehog` for credential and endpoint discovery.
*   **Infrastructure Mapping:** Includes port scanning via `naabu` and cloud bucket enumeration via `s3scanner`.

## Pipeline Stages

0.  **Scope Ingestion:** Domain normalization and wildcard handling.
1.  **Passive Recon:** Subdomain enumeration from multiple sources.
2.  **Live Validation:** Multi-port `httpx` probing with streaming output.
3.  **Service Discovery:** Port scanning for non-HTTP services.
4.  **URL Discovery:** Web crawling and archive data retrieval.
5.  **Cloud Storage:** S3/Cloud bucket misconfiguration checks.
6.  **JS Analysis:** Secret hunting and endpoint mining in static files.
7.  **Content Discovery:** Directory and file fuzzing.
8.  **Parameter Mining:** Automated hidden parameter discovery.
9.  **Vulnerability Scanning:** Targeted template-based checks.
10. **Targeted Checks:** Analysis for CORS, GraphQL, and HTTP smuggling.
11. **Visual Recon:** Automated screenshot generation.
12. **Heuristic Triage:** Signal-to-noise reduction and prioritization.

## Installation

Ensure the following are in your environment path:
`subfinder`, `katana`, `gau`, `nuclei`, `naabu`, `httpx`, `ffuf`, `arjun`, `trufflehog`, `s3scanner`, `wafw00f`, `notify`.

```bash
chmod +x NetRunn3r.sh
```

## Usage

### Basic Scan (Passive)
Recommended for daily monitoring. Compares against history and alerts on new assets.
```bash
./NetRunn3r.sh -d target.com
```

### Full Recon (Active)
Executes the complete 13-stage pipeline including vulnerability scanning.
```bash
./NetRunn3r.sh -d target.com --active --fast-probe
```

### Options
*   `-d, --domain`: Target root domain.
*   `--active`: Enable active scanning stages (fuzzing, vulns).
*   `--fast-probe`: Optimize `httpx` for large-scale discovery (80/443 only).
*   `--scope-file`: Import additional subdomains/roots for scanning.

## Output

Results are stored in a timestamped directory containing:
*   `REPORT.txt`: Technical summary of findings.
*   `REPORT.html`: Interactive dashboard for asset review.
*   Categorized folders for logs, host lists, and vulnerabilities.
