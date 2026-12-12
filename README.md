# X9 - Parameter Fuzzing Tool for Bug Bounty Hunters

X9 is an advanced parameter discovery and fuzzing tool designed specifically for bug bounty hunters and penetration testers. It helps identify potentially vulnerable parameters in web applications through systematic fuzzing and analysis.

## Features

- **Smart Parameter Discovery**: Extracts parameters from HTML forms, JavaScript code, and URLs
- **Parameter Type Classification**: Categorizes parameters as hidden, reusable, or normal
- **Multiple Fuzzing Strategies**: Combine, replace, or add parameters with customizable values
- **Injection Verification**: Automatically verifies successful injections and identifies dangerous reflections
- **Nuclei Template Generation**: Creates ready-to-use Nuclei templates for further validation
- **Smart Injection**: Adapts fuzzing techniques based on parameter types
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

# Verify injections
x9 -l urls.txt -p parameters.txt -v '<b/admiralinjected' -gs combine -vs suffix -vf

# Inject into the POST body, a JSON field, or a header instead of the query
x9 -l urls.txt -p params.txt -vf -ip body
x9 -l urls.txt -p params.txt -vf -ip json
x9 -l urls.txt -p params.txt -vf -ip header

# Diff detection: also flag parameters that change the response (status or
# length) without reflecting — catches hidden params like debug=1, admin=1
x9 -l urls.txt -p params.txt -vf -diff

# Generate Nuclei templates (x9-injection-detection.yaml, x9-open-redirect-detection.yaml)
# They include a headless check, so run nuclei with -headless
x9 -nt
```

### Command Line Options

#### Input Options
- `-l, --list`: File containing list of URLs or use - for stdin
- `-p, --params`: File containing list of parameters to test

#### Fuzzing Options
- `-v, --values`: Fuzz values separated by comma (default: `<b/admiralinjected,"admiralinjected",'admiralinjected'`)
- `-gs, --gen-strategy`: Generation strategy: combine, replace, add (default: combine)
- `-vs, --val-strategy`: Value strategy: suffix, prefix, replace (default: suffix)
- `-vf, --verify`: Verify successful injections
- `-e, --extract`: Extract parameters from URLs and HTML forms
- `-d, --depth`: Maximum crawl depth for parameter discovery (default: 1)
- `-sm, --smart`: Use smart injection techniques based on parameter type
- `-pt, --param-types`: Parameter types to test: hidden, reusable, normal, all (default: all)
- `-sens, --sensitivity`: Detection sensitivity (1-10) (default: 5)
- `-ip, --inject-point`: Where to inject the payload: `query` (default), `body`, `json`, `header`
- `-X, --method`: HTTP method override (default: GET for query/header, POST for body/json)
- `-diff, --diff-detect`: Flag parameters that change the response (status or length) even without reflection (implies `-vf`)
- `-lr, --learn-requests`: Baseline learning requests per URL for `-diff` (default: 6)

#### Configuration Options
- `-c, --concurrency`: Number of concurrent requests (default: 10)
- `-t, --timeout`: Request timeout in seconds (default: 10)
- `-f, --follow-redirects`: Follow redirects (default: true)
- `-k, --insecure`: Skip SSL certificate verification (default: true)
- `-x, --proxy`: Proxy URL (e.g., http://127.0.0.1:8080)
- `-H, --headers`: Custom headers as key:value separated by comma
- `-C, --cookies`: Cookies as key=value separated by semicolon

#### Output Options
Results are printed to stdout (logs go to stderr), so `-s` still prints results and output can be piped. Use `-R` for bare URLs.
- `-o, --output`: Output file to save results
- `-fmt, --format`: Output format: url, json, nuclei (default: url)
- `-V, --verbose`: Verbose output
- `-io, --include-original`: Include original URLs in output
- `-s, --silent`: Silent mode, only output results
- `-nt, --nuclei-template`: Generate Nuclei template for verification

## Parameter Types

X9 classifies parameters into three categories:

1. **Hidden Parameters**: Parameters not directly visible in the web application
2. **Reusable Parameters**: Parameters used in other pages of the web application
3. **Normal Parameters**: Parameters that stick to the pages normally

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
x9 -l urls.txt -c 40 -v 'https://admiral.com' -gs combine -vs replace -p redirect-params.txt -vf -R | nuclei -headless -t x9-open-redirect-detection.yaml -silent
```

## License

MIT License

## Author

Admiral HR (@admiralhr99)