# X9 - Parameter Fuzzing Tool for Bug Bounty Hunters

X9 is an advanced parameter discovery and fuzzing tool designed specifically for bug bounty hunters and penetration testers. It helps identify potentially vulnerable parameters in web applications through systematic fuzzing and analysis.

## Features

- **Smart Parameter Discovery**: Extracts parameters from HTML forms, links and JavaScript, on each page and on the pages it links to
- **JavaScript Rendering**: Optionally reads pages in a headless Chrome, after their scripts built the forms and links (`-headless`)
- **Parameter Type Classification**: Labels every tested parameter normal, reusable or hidden, per site, from the whole input list
- **Parameter Reuse**: Optionally tests each URL with the parameter names seen elsewhere on the same site (`-rp`)
- **Chunking**: Packs several added parameters into one request and re-tests hits one at a time (`-ck`)
- **Multiple Fuzzing Strategies**: Combine, replace, or add parameters with customizable values
- **Injection Verification**: Automatically verifies successful injections and identifies dangerous reflections
- **Nuclei Template Generation**: Creates Nuclei templates from your own `-v` payloads, using the same context checks as x9
- **Custom Contexts**: Add your own reflection contexts as regexes (`-cp`)
- **Large Inputs**: Streams the URL list, caps memory used for duplicate filtering, and can skip repeated endpoints (`-de`)
- **Comprehensive Output**: Detailed reporting in multiple formats (URL, JSON, Nuclei)
- **Statistics Tracking**: Monitors discovered parameters, vulnerabilities, and reflections

## Installation

### Using `go install`

```bash
go install github.com/admiralhr99/x9/cmd/x9@latest
```

### From Source

```bash
# Clone the repository
git clone https://github.com/admiralhr99/x9.git
cd x9

# Build
go build -o x9 ./cmd/x9

# Install
go install ./cmd/x9
```

## Usage

```bash
# Basic usage
x9 -l urls.txt -p parameters.txt -v '<b/admiralinjected' -gs combine -vs suffix

# Extract parameters from HTML
x9 -l urls.txt -e -p parameters.txt -v '<b/admiralinjected' -gs combine -vs suffix

# Also read the pages each URL links to (same host), and test their parameters
x9 -l urls.txt -e -d 2 -v '<b/admiralinjected' -vf

# Single-page apps: run the page's JavaScript first, then read forms, links and scripts
x9 -l urls.txt -headless -d 2 -v '<b/admiralinjected' -vf

# Only keep results whose response has one of these status codes
x9 -l urls.txt -p parameters.txt -vf -fs 200,500-599

# Verify injections
x9 -l urls.txt -p parameters.txt -v '<b/admiralinjected' -gs combine -vs suffix -vf

# Inject into the POST body, a JSON field, or a header instead of the query
x9 -l urls.txt -p params.txt -vf -ip body
x9 -l urls.txt -p params.txt -vf -ip json
x9 -l urls.txt -p params.txt -vf -ip header

# Diff detection: also flag parameters that change the response (status or
# length) without reflecting — catches hidden params like debug=1, admin=1
x9 -l urls.txt -p params.txt -vf -diff

# Also test every URL with the parameter names seen on the site's other URLs
x9 -l urls.txt -p params.txt -rp -vf

# Send 20 added parameters per request; a hit is re-tested one parameter at a
# time so the result names the parameter responsible
x9 -l urls.txt -p params.txt -ck 20 -vf

# Large passive lists: test only one URL per host + path + parameter names
cat gau.txt | x9 -l - -de -p params.txt -vf

# Extra reflection contexts from a file
x9 -l urls.txt -p params.txt -vf -cp patterns.txt

# Generate Nuclei templates (x9-injection-detection.yaml, x9-open-redirect-detection.yaml)
# from the -v values. They include a headless check, so run nuclei with -headless
x9 -nt
x9 -nt -v '<b/mymarker,"mymarker"'
```

### Command Line Options

#### Input Options
- `-l, --list`: File containing list of URLs or use - for stdin
- `-p, --params`: File containing list of parameters to test

#### Fuzzing Options
- `-v, --values`: Fuzz values separated by comma (default: `<b/admiralinjected,"admiralinjected",'admiralinjected'`). Repeat it for more (`-v aaa -v bbb`). A value cannot contain a comma, and a space after a comma belongs to the value
- `-gs, --gen-strategy`: Generation strategy (default: combine). `combine` tests the URL's own and the added parameters one at a time and keeps the rest of the query, `replace` sends only the tested parameter, `add` is the same as `combine`
- `-vs, --val-strategy`: Value strategy: suffix, prefix, replace (default: suffix)
- `-vf, --verify`: Verify successful injections
- `-e, --extract`: Extract parameters from each page's forms, links and JavaScript
- `-d, --depth`: Crawl depth for `-e`: 1 reads only the page itself, 2 also the pages it links to on the same host, and so on (default: 1; above 1 implies `-e`)
- `-hl, --headless`: Read the pages for `-e` and `-d` in a headless Chrome, Chromium or Edge, after their JavaScript ran (implies `-e`). See [JavaScript Rendering](#javascript-rendering)
- `-bp, --browser-path`: Browser to run for `-headless` (default: an installed one)
- `-ns, --no-sandbox`: Run that browser without its sandbox, which root and many containers need. The sandbox protects your machine from malicious pages, so prefer a normal user
- `-sm, --smart`: For fields found with `-e`, keep the default value and add the payload to it as `-vs` says (`lang=en<payload>` instead of `lang=<payload>`), and also report hidden and reusable ones that are not reflected
- `-pt, --param-types`: Parameter types to test: normal, reusable, hidden, external (every `-p` name), all (default: all)
- `-rp, --reuse-params`: Also test each URL with the parameter names seen on other URLs of the same site
- `-ck, --chunk`: Added parameters per request (default: 1). With `-vf`, a hit is re-tested one parameter at a time
- `-sens, --sensitivity`: Detection sensitivity (1-10) (default: 5). From 8 on, payloads in the values of JavaScript objects (`{"name": "<payload>"}`) count as dangerous too
- `-ip, --inject-point`: Where to inject the payload: `query` (default), `body`, `json`, `header`
- `-X, --method`: HTTP method override (default: GET for query/header, POST for body/json)
- `-diff, --diff-detect`: Flag parameters that change the response (status or length) even without reflection (implies `-vf`). A change is only reported if it happens again and a made-up parameter with the same payload does not cause it too, so a site that starts blocking requests does not turn every parameter into a finding
- `-lr, --learn-requests`: Baseline learning requests per URL for `-diff` (default: 6)

#### Advanced Options
- `-de, --dedupe-endpoints`: Test only the first URL per host, path and parameter names
- `-cp, --custom-patterns`: File of extra reflection contexts (see [Custom Patterns](#custom-patterns))
- `-dc, --disable-checks`: Reflection checks to turn off, comma separated (e.g. `template_literal,input_value`, or a custom pattern name)
- `-ms, --max-sample`: Maximum length of reflection samples in output (default: 100)
- `-id, --ignore-duplicates`: Ignore duplicate results (default: true)

#### Configuration Options
- `-c, --concurrency`: Number of concurrent requests, in total across all URLs (default: 10)
- `-t, --timeout`: Request timeout in seconds, 0 for none (default: 10)
- `-f, --follow-redirects`: Follow redirects (default: true)
- `-k, --insecure`: Skip SSL certificate verification (default: true)
- `-x, --proxy`: Proxy URL (e.g., http://127.0.0.1:8080)
- `-H, --headers`: Custom header as key:value. Repeat it for more (`-H 'X-One: a' -H 'X-Two: b'`); each value is then sent exactly as given. A single `-H` can also hold several, separated by comma; there, a piece that does not look like `Name: value` continues the previous value (`-H 'X-Forwarded-For: 1.1.1.1, 2.2.2.2'`). They follow redirects only to the same host and its subdomains, and never from https to http
- `-C, --cookies`: Cookies as key=value separated by semicolon, or `-C` repeated
- `-ua, --user-agent`: Custom User-Agent string
- `-rl, --rate-limit`: Maximum requests per second (default: 0, unlimited)
- `-fs, --filter-status`: Only output results with these response status codes, e.g. `200,301-399`. Without `-vf` this requests each generated URL to learn its status. Redirects are followed by default, so add `-f=false` to filter on 3xx
- `-r, --retry` / `-rw, --retry-wait`: Retries for failed requests and seconds between them (default: 1 / 2)

#### Output Options
Results are printed to stdout (logs go to stderr), so `-s` still prints results and output can be piped. Use `-R` for bare URLs.
- `-o, --output`: Output file to save results
- `-fmt, --format`: Output format: url, json, nuclei (default: url)
- `-V, --verbose`: Verbose output
- `-io, --include-original`: Include original URLs in output
- `-s, --silent`: Silent mode, only output results
- `-nt, --nuclei-template`: Generate Nuclei templates from the `-v` values
- `-np, --no-progress`: Disable progress reporting
- `-so, --stats-only`: Only show statistics

With `-fmt json` each result carries `parameter_type`, `parameter_source` (query, form, javascript, url, wordlist, site), the `payload`, and for a chunk the `chunk_params` sent together.

## Parameter Types

Before fuzzing, x9 reads the whole input list once and records which parameter names each site (host and port) uses. Every parameter tested on a page is then labelled relative to that page:

1. **Normal**: used by this page: in the URL's own query string, or a form field on this page (`-e`).
2. **Reusable**: seen elsewhere on the same site: in another input URL, a page fetched for another URL, or a link or JavaScript key (`-e`). A `-p` name that the site uses somewhere is reusable too.
3. **Hidden**: not visible in normal use: an `<input type="hidden">` field (`-e`), or a `-p` name never seen anywhere on the site.

Names never cross sites: a parameter seen on `a.example` says nothing about `b.example`.

`-rp` adds every name seen on the site to each of its URLs, so `/search?q=` is also tried with the `redirect` and `next` parameters that another page of the same site uses. `-pt` limits testing to some types, e.g. `-pt hidden,reusable`; `-pt external` still selects every `-p` name.

## Extraction and Crawling

`-e` requests each input page once and reads parameter names from its form fields, links and JavaScript, including HTML in comments and script strings. An inline script with more than 100 object keys is page data (translations, feature flags), so its keys are not used as names; URLs in it are. Input URLs with the same host, path and parameter names count as one page.

`-d 2` also reads the pages that page links to, `-d 3` the pages those link to, and so on. Crawled pages only contribute parameter names, which are tested on the input URL; the pages themselves are not tested. Add them to the list for that.

The crawler stays on the input URL's host and reads at most 100 linked pages per input URL. It skips static files, and links that look like they log out, delete or cancel something, because following those can change data, especially with `-C`. That check goes by the URL's wording and can miss a link, so take care when crawling with a privileged session.

## JavaScript Rendering

Many sites send an almost empty page and build everything with JavaScript. With `-headless`, x9 opens each page in a headless browser, waits until it stops loading and changing, and reads parameter names from:

- the finished page, including shadow DOM and frames of the same site, and the HTML the server sent
- all JavaScript the page loaded: files, inline code, modules, `eval` and `blob:` code. Names come from URLs in strings, `searchParams.get("name")` calls and the form fields that React or Vue code creates, so forms that are not shown yet are found too. Scripts from other domains count as well, because many sites keep their code on a separate CDN, except those of well-known services such as Google Tag Manager
- the URLs the page requested in the background

It needs Chrome, Chromium or Edge; x9 never downloads a browser. Use a current version: old ones do not hand out shadow DOM (seen with Chromium 131), so fields in it are missed. Only reading pages uses it: fuzzing requests are sent the normal way and are as fast as without it.

- `-H`, `-C`, `-ua`, `-x`, `-k` and `-rl` apply to the browser too. Headers only go to the page's own scheme, host and port, and cookies to its host, not to the CDNs and trackers it loads. Cookies of an https page are never sent over http. A custom `Host` header and a SOCKS proxy with a login are not possible.
- Each page starts with empty storage and only the `-C` cookies. It cannot leave its host, open windows or download files. Images, fonts and media are not requested, `confirm()` and `prompt()` are cancelled, and x9 clicks nothing and submits no forms.
- The page's own scripts run as they would for a visitor, so they can send any request the site makes on load, including POST requests.
- A page gets 15 seconds, or `-t` if that is longer. After that it is read as it is. If the browser cannot load a page, x9 reads it without JavaScript and says so.
- At most 8 pages are open at a time, fewer with a lower `-c`. Expect a few seconds per page and more requests than without `-headless`, because the scripts have to be loaded.

## Chunking

The URL's own parameters are always changed one at a time, so pages that need all their parameters keep loading. Added parameters (`-p`, `-rp`, `-e`) can be packed: `-ck 20` sends 20 of them per request, all with the same payload, which cuts the request count about 20 times for large wordlists. With `-vf`, a request that reflects or reacts is re-tested one parameter at a time and each responsible parameter is reported; if none does it alone, the chunk itself is reported. Without `-vf` the chunked URLs are printed as they are.

Servers reject very long requests (often around 8 KB, some much earlier). x9 first sends one harmless request of the full chunk size per URL, and uses smaller chunks where the server refuses it.

## Custom Patterns

`-cp` adds reflection contexts that the built-in checks don't know. The file has one `name: regex` per line; `FUZZ` stands for the injected value and is required. Blank lines and lines starting with `#` are ignored. Patterns use Go (RE2) syntax.

```text
# reflection inside an HTML comment
html_comment: <!--[^>]*FUZZ
# reflection inside a <style> block
css_value: <style[^>]*>[^<]*FUZZ
```

A match is reported as dangerous with the reflection type `custom:<name>`. Built-in checks run first; custom patterns are tried in name order. `-dc <name>` turns one off. A malformed file stops x9 with the line number of the problem.

## Large Inputs

The URL list (file or stdin) is read twice as a stream, once to learn every site's parameter names and once to fuzz, so it never has to fit in memory; stdin is spooled to a temporary file that is removed when the run finishes or is interrupted. The duplicate filter stores 8-byte hashes and resets after 2 million results. `-de` keeps only the first URL per host, path and parameter names, which removes most of the repetition in passive sources such as wayback data (`?id=1`, `?id=2`, ...).

## Nuclei Templates

`x9 -nt` writes two templates based on `-v`:

- `x9-injection-detection.yaml` for the reflection payloads. Its HTTP matchers are x9's own context checks (a tag payload such as `<b/marker`, or a payload unencoded inside a JavaScript string or an HTML attribute value), so an encoded reflection does not match. Its headless check looks in the rendered DOM for an element or attribute named after the marker, which only a payload that broke out of its context creates.
- `x9-open-redirect-detection.yaml` for the host of a URL given with `-v` (e.g. `-v https://redirect.example`); `example.com` when there is none. Use a domain you control.

Generate templates with the same `-v` you fuzz with, and run nuclei with `-headless`. When you give nuclei its targets with `-l` or `-u` from a script or CI job, add `-no-stdin`: it also reads targets from stdin and can wait forever on one that stays open. Piping x9 into nuclei is not affected.

## Injection Strategies

### Generation Strategies

- **Combine**: Keep existing parameters and add new ones from the parameter list
- **Replace**: Replace existing parameters with parameters from the list (each request carries only the tested parameter)
- **Add**: Add parameters from the list to the URL, keeping existing ones

### Value Strategies

- **Suffix**: Append the fuzz value to the original parameter value
- **Prefix**: Prepend the fuzz value to the original parameter value
- **Replace**: Replace the original parameter value with the fuzz value

## Examples

### Basic Parameter Discovery

```bash
x9 -l urls.txt -p parameters.txt -v '<b/admiralinjected' -gs combine -vs suffix
```

### Finding XSS Vulnerabilities

```bash
x9 -l urls.txt -c 40 -v '<b/admiralinjected,"admiralinjected"' -gs combine -vs suffix -p xss-params.txt -vf -R | nuclei -headless -t x9-injection-detection.yaml -silent
```

### Finding Open Redirect Vulnerabilities

```bash
# The template follows -v, so generate it with the same redirect target
x9 -nt -v 'https://redirect.example'
# No -vf here: a redirect is seen by nuclei, not as a reflection
x9 -l urls.txt -c 40 -v 'https://redirect.example' -gs combine -vs replace -p redirect-params.txt -R | nuclei -headless -t x9-open-redirect-detection.yaml -silent
```

## Known Limitations

- Without `-headless`, `-e` and `-d` read the HTML the server sends and do not run JavaScript, so fields and links that only exist after scripts run are missed.
- `-headless` does not click or scroll, so content that only loads after that is found only as far as the page's scripts name it. Frames of other sites are not read.
- `-vf` checks the server's response, also with `-headless`: a value that only the page's JavaScript writes into the page is not reported as a reflection.
- With `-e -rp`, names found on pages are shared as pages are read, so URLs early in the list may miss names found later. Names in the input URLs themselves are always shared.
- Requests are built with Go's `url.Values`, which re-encodes and sorts the query. Pages that depend on exact parameter order or encoding (e.g. signed URLs) may not load the same way.
- The `template_literal` check reads the scripts in a page, or the whole response if it is not HTML. In a plain text response, a value between backticks is therefore taken for one; `-dc template_literal` turns the check off.
- A reflection inside an HTML comment, `<textarea>` or `<title>` can still be reported as `html_tag`, because the detector does not model those contexts.
- `-diff` compares status and length only, so a parameter that swaps a text for another of the same length is missed.

## Responsible Use

x9 sends real requests to the hosts you give it. Use it only against targets you are allowed to test: assets in scope of a bug bounty program, or systems you own or have written permission to test. Testing systems without permission is illegal in most countries.

- Read the program's rules first, and respect its scope, exclusions and any rate limits. Use `-rl` to cap requests per second and `-c` to lower concurrency.
- If the program asks researchers to identify their traffic, add the header it requires with `-H` (e.g. `-H 'X-Bug-Bounty: yourname'`).
- The payloads are harmless markers that only show whether input is reflected; x9 does not try to exploit what it finds. Confirm and report findings by hand, following the program's disclosure policy.

The authors are not responsible for misuse of this tool.

## License

MIT License, see [LICENSE](LICENSE).

## Author

Admiral HR (@admiralhr99)