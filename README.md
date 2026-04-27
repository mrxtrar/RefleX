# XSS Reflector

**Reflected Parameter Discovery Tool** — finds URLs where query parameters are reflected in the HTTP response and categorizes them by reflection context.

> This tool does **not** exploit anything. It identifies reflected parameters so you can feed them into advanced XSS/SQLi tools later.

---

## Features

| Feature | Description |
|---------|-------------|
| **Param Exploder** | Tests each parameter individually — if a URL has `?a=1&b=2&c=3`, it generates 3 separate tests |
| **Context Detection** | Tags each reflection as `JS`, `HTML`, `ATTR`, or `EVENT` |
| **Multi-threaded** | Configurable thread count for fast scanning |
| **Deduplication** | Removes duplicate URL+param combinations |
| **Categorized Output** | Separate files for JS-context, HTML-context, and attribute-context reflections |
| **Stdin Support** | Pipe URLs directly from other tools |

---

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Basic

```bash
python xss_reflector.py -i urls.txt
```

### With options

```bash
python xss_reflector.py -i urls.txt -o results -t 20 --timeout 15 -v
```

### From stdin (pipe from other tools)

```bash
cat urls.txt | python xss_reflector.py --stdin
echo "https://example.com/search?q=test" | python xss_reflector.py --stdin
```

### Full options

```
  -i, --input FILE     Input file with URLs (one per line)
  --stdin              Read URLs from stdin
  -o, --output DIR     Output directory (default: xss_output)
  -t, --threads N      Concurrent threads (default: 10)
  --timeout SECS       HTTP timeout per request (default: 10)
  -d, --delay SECS     Delay between requests (default: 0)
  -v, --verbose        Show non-reflected results too
```

---

## How It Works

```
input.txt (raw URLs)
       │
       ▼
[1] Filter — keep only URLs with proper query parameters
       │
       ▼
[2] Param Exploder — test each parameter individually
       ?name=CANARY&s=abc   (test name)
       ?name=xyz&s=CANARY   (test s)
       │
       ▼
[3] Scan — send requests, check if canary is reflected
       │
       ▼
[4] Context Detection — JS / HTML / ATTR / EVENT
       │
       ▼
[5] Dedup + Save
       │
       ▼
OUTPUT FILES:
  reflected_all.txt      — all reflected URLs
  reflected_js.txt       — JS context reflections
  reflected_html.txt     — HTML body reflections
  reflected_attr.txt     — attribute reflections
  reflected_details.txt  — full detail per finding
```

---

## Output Format

### reflected_details.txt

```
[JS] [param=q] [status=200] https://example.com/search?q=
[HTML] [param=name] [status=200] https://example.com/page?name=&id=5
[ATTR] [param=value] [status=200] https://example.com/form?value=
[JS,ATTR] [param=callback] [status=200] https://example.com/api?callback=
```

### Other files

One URL per line, ready to pipe into your next tool:

```
https://example.com/search?q=
https://example.com/page?name=
```

---

## Example Pipeline

```bash
# 1. Gather URLs (waybackurls, gau, etc.)
echo "target.com" | gau > all_urls.txt

# 2. Find reflected params
python xss_reflector.py -i all_urls.txt -t 30 -o results

# 3. Feed into XSS scanner
cat results/reflected_js.txt | dalfox pipe

# 4. Feed into SQLi scanner
cat results/reflected_all.txt | sqlmap --batch -m -
```

---

## License

MIT
