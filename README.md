# PyBuster

A multithreaded directory and file enumeration tool for web servers. Discovers hidden directories and files by brute-forcing paths using a wordlist.
Built as a learning project to understand how directory enumeration tools work under the hood. For production use, check out tools like [gobuster](https://github.com/OJ/gobuster) or [dirbuster](https://gitlab.com/kalilinux/packages/dirbuster).

![PyBuster demo](screenshots/scan_demo.gif)

## Features
- **Multithreaded scanning**: configurable thread count for fast enumeration
- **Recursive mode**: automatically scans discovered directories
- **Status code filtering**: only show results matching specific HTTP status codes
- **Verbose mode**: see each URL as it's being tested
- **Color-coded output**: status codes colored by range (2xx green, 3xx cyan, 4xx red)

## Usage

```bash
# Basic scan
python pybuster.py -u http://target.com -w /path/to/wordlist.txt

# Recursive scan with 20 threads
python pybuster.py -u http://target.com -w /path/to/wordlist.txt -t 20 -r

# Only show 200 and 302 responses
python pybuster.py -u http://target.com -w /path/to/wordlist.txt -c 200 302

# Verbose mode
python pybuster.py -u http://target.com -w /path/to/wordlist.txt -v
```

## Options

| Flag              | Description                                   | Default     |
| ----------------- | --------------------------------------------- | ----------- |
| `-u, --url`       | Target URL to scan                            | _required_  |
| `-w, --wordlist`  | Path to wordlist file                         | _required_  |
| `-t, --threads`   | Number of concurrent threads                  | 10          |
| `-r, --recursive` | Recursively scan discovered directories       | off         |
| `-v, --verbose`   | Show each URL as it is scanned                | off         |
| `-c, --codes`     | Only show results matching these status codes | all non-404 |
| `--timeout`       | Request timeout in seconds                    | 5.0         |
| `--no-banner`     | Suppress the ASCII banner                     | off         |

## Installation

```bash
git clone https://github.com/Mounif-El-Khatib/PyBuster.git
cd PyBuster
pip install -r requirements.txt
```

## Screenshots

### Basic scan against Metasploitable 2

![Basic scan](screenshots/basic_scan.png "Basic scan")
### Filtering by status code

![Filtering by status code](screenshots/scan_200.png)

## How It Works

PyBuster reads a wordlist and distributes paths across a thread pool. Each worker thread appends a path to the target URL and sends an HTTP GET request (without following redirects). Non-404 responses are reported with their status code and content length.

In recursive mode, when a directory is discovered (indicated by a 301 redirect or a 200 response on a path ending with `/`), the entire wordlist is re-queued under that directory. A set of visited directories prevents infinite loops.

## Background

This tool was originally built as part of an Ethical Hacking course at university, then rewritten and cleaned up as a standalone project.

## Disclaimer

This tool is intended for authorized security testing and educational purposes only. Unauthorized use against systems you do not own or have explicit permission to test is illegal. The author assumes no liability for misuse.

## License

MIT
