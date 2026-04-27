#!/usr/bin/env python3
"""
XSS Reflector v1.0.0
====================
Reflected Parameter Discovery Tool

Finds URLs where query parameters are reflected in the HTTP response,
detects the reflection context (JS, HTML body, HTML attribute, event handler),
and outputs categorized results for downstream exploitation tools.

Core features:
  - Per-parameter testing (param exploder)
  - Reflection context detection (JS / HTML / ATTR / EVENT)
  - Multi-threaded scanning
  - Deduplication and normalization
  - Categorized output files

Usage:
  python xss_reflector.py -i urls.txt
  python xss_reflector.py -i urls.txt -o results -t 20 --timeout 15
  cat urls.txt | python xss_reflector.py --stdin
"""

import argparse
import io
import os
import re
import sys
import time
import random
import string
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from concurrent.futures import ThreadPoolExecutor, as_completed

# Force UTF-8 stdout on Windows to avoid encoding errors
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(
        sys.stdout.buffer, encoding="utf-8", errors="replace"
    )
    sys.stderr = io.TextIOWrapper(
        sys.stderr.buffer, encoding="utf-8", errors="replace"
    )

# ---------------------------------------------------------------------------
# Optional dependency: requests
# ---------------------------------------------------------------------------
try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    print("[!] 'requests' library is required. Install with: pip install requests")
    sys.exit(1)

# Suppress SSL warnings globally
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Optional dependency: colorama (graceful fallback)
# ---------------------------------------------------------------------------
try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = ""
    class Style:
        BRIGHT = RESET_ALL = ""

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
CANARY_PREFIX = "r3fl3ct"
VERSION = "1.0.0"
DEFAULT_TIMEOUT = 10
DEFAULT_THREADS = 10
DEFAULT_DELAY = 0

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "close",
}


# ============================= UTILITIES ====================================

def generate_canary():
    """Generate a unique canary string that won't appear naturally in pages."""
    suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    return f"{CANARY_PREFIX}{suffix}"


def banner():
    """Print the tool banner."""
    print(
        f"\n{Fore.CYAN}{Style.BRIGHT}"
        f"  +================================================+\n"
        f"  |         XSS REFLECTOR  v{VERSION}                |\n"
        f"  |    Reflected Parameter Discovery Tool          |\n"
        f"  +================================================+"
        f"{Style.RESET_ALL}\n"
    )


# ======================== STEP 1: FILTER URLS ===============================

# Matches http(s) URLs that contain at least one query parameter with a key
URL_PARAM_REGEX = re.compile(r"https?://[^\s]+\?[^\s]*\w+=")


def filter_parameterized_urls(urls):
    """
    Keep only URLs that have proper query parameters.
    Rejects random '=' signs in paths, base64 blobs, etc.
    """
    filtered = []
    for raw in urls:
        url = raw.strip()
        if url and URL_PARAM_REGEX.match(url):
            filtered.append(url)
    return filtered


# ===================== STEP 2: PARAM EXPLODER ===============================

def explode_params(url):
    """
    For a URL with N query parameters, produce N test variants.
    Each variant replaces exactly ONE parameter value with a unique canary
    while keeping all other parameters at their original values.

    Example
    -------
    Input:  https://example.com/page?name=xyz&s=abc

    Output: [
        ("name", "https://example.com/page?name=r3fl3ctabc12345&s=abc", "r3fl3ctabc12345"),
        ("s",    "https://example.com/page?name=xyz&s=r3fl3ctdef67890", "r3fl3ctdef67890"),
    ]
    """
    parsed = urlparse(url)
    # keep_blank_values=True so ?q= doesn't get dropped
    params = parse_qs(parsed.query, keep_blank_values=True)

    variants = []
    for target_param in params:
        canary = generate_canary()
        new_params = {}
        for key, values in params.items():
            if key == target_param:
                new_params[key] = canary
            else:
                # Take the first value (most common case)
                new_params[key] = values[0] if values else ""

        new_query = urlencode(new_params)
        new_url = urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment,
        ))
        variants.append((target_param, new_url, canary))

    return variants


# ================== STEP 3: REFLECTION + CONTEXT ===========================

def detect_context(response_text, canary):
    """
    Detect WHERE in the HTML the canary string is reflected.

    Returns a list of context labels:
        JS    – inside <script>…</script> blocks
        EVENT – inside event-handler attributes (onclick, onerror, …)
        ATTR  – inside other HTML tag attributes (value, href, src, …)
        HTML  – in the HTML body text (outside tags / attributes)
    """
    contexts = []

    if canary not in response_text:
        return contexts

    escaped_canary = re.escape(canary)

    # --- JS context: inside <script> tags ---
    script_re = re.compile(r"<script[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)
    for m in script_re.finditer(response_text):
        if canary in m.group(1):
            contexts.append("JS")
            break

    # --- Event-handler context (onclick, onerror, onload, …) ---
    event_re = re.compile(
        r"<[^>]+\bon\w+\s*=\s*[\"'][^\"']*" + escaped_canary,
        re.IGNORECASE,
    )
    if event_re.search(response_text):
        contexts.append("EVENT")

    # --- HTML attribute context (value, href, src, action, …) ---
    attr_keywords = (
        r"(?:value|href|src|action|content|alt|title|placeholder|name|id|class"
        r"|data-[\w-]+|style|formaction|srcdoc|poster)"
    )
    attr_re = re.compile(
        r"<[^>]+" + attr_keywords + r"\s*=\s*[\"'][^\"']*" + escaped_canary,
        re.IGNORECASE,
    )
    if attr_re.search(response_text):
        contexts.append("ATTR")

    # --- Fallback: HTML body text ---
    if not contexts:
        contexts.append("HTML")

    return contexts


def check_reflection(param_name, url, canary, timeout):
    """
    Send a GET request to *url* (which has the canary injected into
    one parameter) and check whether the canary appears in the response.

    Returns a result dict on reflection, or None.
    """
    try:
        resp = requests.get(
            url,
            headers=HEADERS,
            timeout=timeout,
            allow_redirects=True,
            verify=False,
        )

        body = resp.text

        if canary not in body:
            return None

        contexts = detect_context(body, canary)

        # Build a normalized URL with the reflected param's value blanked
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        normalized = {}
        for key, values in params.items():
            if key == param_name:
                normalized[key] = ""
            else:
                normalized[key] = values[0] if values else ""
        norm_query = urlencode(normalized)
        norm_url = urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            norm_query,
            parsed.fragment,
        ))

        return {
            "url": norm_url,
            "param": param_name,
            "contexts": contexts,
            "status_code": resp.status_code,
        }

    except RequestException:
        return None
    except Exception:
        return None


# ===================== STEP 4: DEDUPLICATION ================================

def deduplicate_results(results):
    """Remove duplicate (url + param) entries."""
    seen = set()
    unique = []
    for r in results:
        key = f"{r['url']}|{r['param']}"
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique


# ====================== STEP 5: SAVE OUTPUT ================================

def save_results(results, output_dir):
    """
    Write categorized output files:
        reflected_all.txt     – every reflected URL (one per line)
        reflected_js.txt      – JS / EVENT context only
        reflected_html.txt    – HTML body context only
        reflected_attr.txt    – Attribute context only
        reflected_details.txt – full detail per finding
    """
    os.makedirs(output_dir, exist_ok=True)

    paths = {
        "all":    os.path.join(output_dir, "reflected_all.txt"),
        "js":     os.path.join(output_dir, "reflected_js.txt"),
        "html":   os.path.join(output_dir, "reflected_html.txt"),
        "attr":   os.path.join(output_dir, "reflected_attr.txt"),
        "detail": os.path.join(output_dir, "reflected_details.txt"),
    }

    buckets = {"all": set(), "js": set(), "html": set(), "attr": set()}

    for r in results:
        buckets["all"].add(r["url"])
        if "JS" in r["contexts"] or "EVENT" in r["contexts"]:
            buckets["js"].add(r["url"])
        if "HTML" in r["contexts"]:
            buckets["html"].add(r["url"])
        if "ATTR" in r["contexts"]:
            buckets["attr"].add(r["url"])

    for key in ("all", "js", "html", "attr"):
        with open(paths[key], "w", encoding="utf-8") as fh:
            for line in sorted(buckets[key]):
                fh.write(line + "\n")

    with open(paths["detail"], "w", encoding="utf-8") as fh:
        for r in results:
            ctx = ",".join(r["contexts"])
            fh.write(f"[{ctx}] [param={r['param']}] [status={r['status_code']}] {r['url']}\n")

    return {k: len(v) for k, v in buckets.items()}


# =============================== MAIN ======================================

def main():
    banner()

    parser = argparse.ArgumentParser(
        description="XSS Reflector – Find reflected parameters in URLs",
    )
    parser.add_argument(
        "-i", "--input",
        help="Input file containing URLs (one per line)",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read URLs from stdin instead of a file",
    )
    parser.add_argument(
        "-o", "--output",
        default="xss_output",
        help="Output directory (default: xss_output)",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Number of concurrent threads (default: {DEFAULT_THREADS})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-d", "--delay",
        type=float,
        default=DEFAULT_DELAY,
        help="Delay between requests in seconds (default: 0)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show non-reflected results too",
    )

    args = parser.parse_args()

    # ---- Read URLs ----
    if args.stdin:
        raw_urls = [line.strip() for line in sys.stdin if line.strip()]
    elif args.input:
        if not os.path.isfile(args.input):
            print(f"{Fore.RED}[!] Input file not found: {args.input}")
            sys.exit(1)
        with open(args.input, "r", encoding="utf-8") as fh:
            raw_urls = [line.strip() for line in fh if line.strip()]
    else:
        parser.print_help()
        print(f"\n{Fore.RED}[!] Provide either -i <file> or --stdin")
        sys.exit(1)

    print(f"{Fore.WHITE}[*] Loaded {len(raw_urls)} raw URLs")

    # ---- Step 1: Filter ----
    print(f"{Fore.CYAN}[+] Step 1: Filtering parameterized URLs...")
    param_urls = filter_parameterized_urls(raw_urls)
    print(f"{Fore.GREEN}    +-- {len(param_urls)} URLs with valid query parameters")

    if not param_urls:
        print(f"{Fore.YELLOW}[!] No parameterized URLs found. Nothing to do.")
        sys.exit(0)

    # ---- Step 2: Explode ----
    print(f"{Fore.CYAN}[+] Step 2: Exploding parameters for individual testing...")
    tasks = []
    for url in param_urls:
        tasks.extend(explode_params(url))
    print(f"{Fore.GREEN}    +-- {len(tasks)} individual parameter tests generated")

    # ---- Step 3: Scan ----
    print(
        f"{Fore.CYAN}[+] Step 3: Scanning for reflections "
        f"({args.threads} threads, {args.timeout}s timeout)..."
    )

    results = []
    completed = 0
    total = len(tasks)
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        future_map = {}
        for param_name, test_url, canary in tasks:
            fut = pool.submit(
                check_reflection,
                param_name, test_url, canary, args.timeout,
            )
            future_map[fut] = (param_name, test_url)

        for fut in as_completed(future_map):
            completed += 1
            param_name, test_url = future_map[fut]

            try:
                result = fut.result()
            except Exception:
                result = None

            if result:
                ctx_tag = ",".join(result["contexts"])
                print(
                    f"{Fore.GREEN}    [REFLECTED] [{ctx_tag}] "
                    f"param={result['param']} -> {result['url']}"
                )
                results.append(result)
            elif args.verbose:
                print(f"{Fore.RED}    [  MISS  ] param={param_name} -> {test_url}")

            # Progress indicator every 50 tasks
            if completed % 50 == 0 or completed == total:
                elapsed = time.time() - start_time
                rate = completed / elapsed if elapsed > 0 else 0
                print(
                    f"{Fore.WHITE}    ... [{completed}/{total}] "
                    f"({rate:.1f} req/s)"
                )

            if args.delay > 0:
                time.sleep(args.delay)

    elapsed_total = time.time() - start_time

    # ---- Step 4: Deduplicate ----
    print(f"{Fore.CYAN}[+] Step 4: Deduplicating results...")
    results = deduplicate_results(results)
    print(f"{Fore.GREEN}    +-- {len(results)} unique reflected parameters")

    if not results:
        print(f"{Fore.YELLOW}[!] No reflections found.")
        sys.exit(0)

    # ---- Step 5: Save ----
    print(f"{Fore.CYAN}[+] Step 5: Saving results...")
    counts = save_results(results, args.output)

    print(
        f"\n{Fore.GREEN}{Style.BRIGHT}[+] Complete in {elapsed_total:.1f}s\n"
        f"{Fore.WHITE}"
        f"    |-- Total reflected:   {counts['all']}\n"
        f"    |-- JS context:        {counts['js']}\n"
        f"    |-- HTML body context: {counts['html']}\n"
        f"    |-- ATTR context:      {counts['attr']}\n"
        f"    |\n"
        f"    |-- {args.output}/reflected_all.txt\n"
        f"    |-- {args.output}/reflected_js.txt\n"
        f"    |-- {args.output}/reflected_html.txt\n"
        f"    |-- {args.output}/reflected_attr.txt\n"
        f"    +-- {args.output}/reflected_details.txt\n"
    )


if __name__ == "__main__":
    main()
