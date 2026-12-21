# brokenlinks

A Python script to detect broken links in a given URL.

## Requirements

- Python 3.10+
- [requests](https://pypi.org/project/requests/)
- [beautifulsoup4](https://pypi.org/project/beautifulsoup4/)

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

```
python brokenlinks.py <url> [--depth N] [--timeout SEC] [--no-same-domain]
```

### Arguments

| Argument | Default | Description |
|---|---|---|
| `url` | — | Starting URL to check |
| `--depth N` | `2` | Same-site pages to follow. `0` checks links on the start page only |
| `--timeout SEC` | `10` | HTTP request timeout in seconds |
| `--max-pages N` | `200` | Stop after this many URLs |
| `--delay SEC` | `0` | Pause between requests |
| `--no-same-domain` | off | Follow links onto other sites, up to `--depth` |
| `--allow-private` | off | Scan a loopback or private start host |
| `--ignore-robots` | off | Fetch URLs that `robots.txt` disallows |
| `--trust-env` | off | Use `HTTP(S)_PROXY` and `netrc` |
| `--json` | off | Print a JSON report to stdout |

External links are checked even when they are not followed. `--no-same-domain` is what turns those checks into further crawling.

### Examples

Check the links on one page:

```bash
python brokenlinks.py https://example.com --depth 0
```

Crawl up to 3 levels on the same site:

```bash
python brokenlinks.py https://example.com --depth 3
```

Check a local site. Only that host is contacted, and only on port 80, 443, or the port in the start URL:

```bash
python brokenlinks.py http://127.0.0.1:8080 --allow-private --depth 1
```

## Output

Each URL is printed as `OK`, `BROKEN`, `WARN`, or `SKIP`:

```
OK      [200]  https://example.com/page
BROKEN  [404]  https://example.com/missing
WARN    [403]  https://example.com/private
SKIP    [ERR]  http://169.254.169.254/  (disallowed address)
```

`401`, `403`, and `429` are warnings. They do not fail the run. Connection failures, `404`, `410`, and other `4xx`/`5xx` statuses do.

The process exits with code `1` when any link is broken, `2` when the start URL is rejected, and `0` otherwise.

## Security

The checker issues real HTTP GET requests. Use it on sites you are willing to fetch.

- Only `http` and `https` links are requested. `javascript:`, `mailto:`, `data:`, and other schemes are ignored.
- Usernames and passwords in URLs are stripped and never sent.
- Addresses are approved inside DNS resolution, at the moment of connection. Loopback, private, shared, multicast, and reserved addresses are refused by default. Octal, decimal, and hexadecimal IP literals are covered because the system resolver expands them.
- Link-local networks and cloud metadata addresses (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`) are always refused, including as redirect targets.
- `--allow-private` allows the start host only. Links to other private hosts are still refused, and private ports other than 80, 443, and the start port are refused.
- Response bodies are capped. Crawl size is capped by `--depth` and `--max-pages`.
- `robots.txt` is respected unless `--ignore-robots` is set.
- Proxy and `netrc` credentials are not used unless `--trust-env` is set. A proxy resolves names itself and can bypass the address checks.
- Control characters and bidirectional marks are removed from printed URLs.

## Tests

```bash
python3 -m unittest test_brokenlinks
```
