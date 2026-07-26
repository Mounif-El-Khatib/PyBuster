#!/usr/bin/env python3
"""
PyBuster - Threaded Directory Buster

A multithreaded directory and file enumeration tool for web servers.
Discovers hidden directories and files by brute-forcing paths using a wordlist.

Author: Mounif El Khatib
License: MIT

Disclaimer: This tool is intended for authorized security testing and
educational purposes only. Unauthorized use against systems you do not
own or have explicit permission to test is illegal.

Usage:
    python pybuster.py -u <url> -w <wordlist> [-t THREADS] [-r] [-v] [-c CODES ...]
"""

import argparse
import datetime
import sys
import time
from queue import Empty, Queue
from threading import Event, Lock, Thread
from urllib.parse import urlparse

import requests
from termcolor import colored
from tqdm import tqdm

VERSION = "1.0.0"
OUTPUT_WIDTH = 90

BANNER = r"""
 ____        ____            _
|  _ \ _   _| __ ) _   _ ___| |_ ___ _ __
| |_) | | | |  _ \| | | / __| __/ _ \ '__|
|  __/| |_| | |_) | |_| \__ \ ||  __/ |
|_|    \__, |____/ \__,_|___/\__\___|_|
       |___/
"""


def validate_url(value):
    """Validate that the input is a properly formatted URL."""
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        raise argparse.ArgumentTypeError(f"Invalid URL: {value}")
    return value


def validate_status_code(value):
    """Validate a single status code is an integer between 100-599."""
    try:
        code = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a valid integer")
    if not (100 <= code <= 599):
        raise argparse.ArgumentTypeError(f"{code} is not a valid HTTP status code (100-599)")
    return code


def parse_args(argv=None):
    """Parse and return command-line arguments."""
    parser = argparse.ArgumentParser(
        description="PyBuster - Threaded Directory Buster",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-u", "--url",
        help="Target URL to scan",
        type=validate_url,
        required=True,
    )
    parser.add_argument(
        "-w", "--wordlist",
        help="Path to wordlist file",
        type=argparse.FileType("r"),
        required=True,
    )
    parser.add_argument(
        "-t", "--threads",
        help="Number of concurrent threads",
        type=int,
        default=10,
    )
    parser.add_argument(
        "-r", "--recursive",
        help="Recursively scan discovered directories",
        action="store_true",
    )
    parser.add_argument(
        "-v", "--verbose",
        help="Show each URL as it is scanned",
        action="store_true",
    )
    parser.add_argument(
        "-c", "--codes",
        help="Only show results matching these status codes",
        type=validate_status_code,
        nargs="+",
    )
    parser.add_argument(
        "--timeout",
        help="Request timeout in seconds",
        type=float,
        default=5.0,
    )
    parser.add_argument(
        "--no-banner",
        help="Suppress the ASCII banner",
        action="store_true",
    )
    return parser.parse_args(argv)


def read_wordlist(filepath):
    """Read a wordlist file and return a list of words."""
    with open(filepath) as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def test_url(url, timeout):
    """Send a GET request and return (status_code, content_length) or (None, None)."""
    try:
        resp = requests.get(url, allow_redirects=False, timeout=timeout)
        if resp.status_code != 404:
            return resp.status_code, len(resp.content)
    except requests.RequestException:
        pass
    return None, None


def colorize_status(code):
    """Color a status code based on its range."""
    if 200 <= code < 300:
        return colored(str(code), "green")
    elif 300 <= code < 400:
        return colored(str(code), "cyan")
    elif 400 <= code < 500:
        return colored(str(code), "red")
    return colored(str(code), "yellow")


def format_result(url, code, size):
    """Format a found URL with aligned status code and size."""
    prefix = f"==> Found: {url}"
    suffix = f"CODE:{colorize_status(code)}|SIZE:{size}"
    # Calculate padding using raw (uncolored) suffix length
    raw_suffix = f"CODE:{code}|SIZE:{size}"
    padding = max(1, OUTPUT_WIDTH - len(prefix) - len(raw_suffix))
    return f"{prefix}{' ' * padding}{suffix}"


def separator(msg, width=OUTPUT_WIDTH):
    """Print a centered message with '=' padding."""
    pad = max(0, (width - len(msg)) // 2)
    print(f"{'=' * pad}{msg}{'=' * pad}")


def worker(queue, lock, progress, wordlist, visited_dirs, args, base_url, stop_event):
    """Worker thread that pulls paths from the queue and tests them."""
    while not stop_event.is_set():
        try:
            path = queue.get(timeout=0.5)
        except Empty:
            continue
        if path is None:
            break

        url = base_url.rstrip("/") + "/" + path
        code, size = test_url(url, args.timeout)

        if args.verbose:
            tqdm.write(f"\r\033[K ==> Scanning {url}", end="")

        if code is not None:
            if args.codes is None or code in args.codes:
                with lock:
                    tqdm.write(format_result(url, code, size))

            # Queue subdirectories if recursive mode is on
            is_dir = code == 301 or (code == 200 and url.endswith("/"))
            if args.recursive and is_dir:
                normalized = path if path.endswith("/") else path + "/"
                with lock:
                    if normalized not in visited_dirs:
                        visited_dirs.add(normalized)
                        new_paths = [normalized + word + "/" for word in wordlist]
                        for p in new_paths:
                            queue.put(p)
                        progress.total += len(new_paths)
                        progress.refresh()

        with lock:
            progress.update(1)
        queue.task_done()


def scan(args):
    """Run the directory scan."""
    base_url = args.url.rstrip("/") + "/"
    wordlist = read_wordlist(args.wordlist.name)

    queue = Queue()
    lock = Lock()
    stop_event = Event()
    visited_dirs = set()

    for word in wordlist:
        queue.put(word + "/")

    progress = tqdm(
        total=queue.qsize(),
        desc="Scanning",
        ncols=OUTPUT_WIDTH,
        bar_format="{l_bar}{bar} {n_fmt}/{total_fmt}",
        leave=False,
        position=1,
    )

    threads = []
    for _ in range(args.threads):
        t = Thread(
            target=worker,
            args=(queue, lock, progress, wordlist, visited_dirs, args, base_url, stop_event),
        )
        t.start()
        threads.append(t)

    try:
        queue.join()
    except KeyboardInterrupt:
        stop_event.set()
        raise
    finally:
        # Signal all threads to stop
        for _ in threads:
            queue.put(None)
        for t in threads:
            t.join(timeout=2)
        progress.close()
        print("\r\033[K", end="")


def main():
    args = parse_args()

    # Hide cursor during scan
    print("\033[?25l", end="")

    try:
        if not args.no_banner:
            print(colored(BANNER, "cyan"))

        print(f"PyBuster v{VERSION}\n")
        print(f"Target: {args.url.rstrip('/')}/")
        print(f"Threads: {args.threads}")
        print(f"Recursive: {args.recursive}")
        if args.codes:
            print(f"Status codes: {', '.join(str(c) for c in args.codes)}")
        separator(" Starting Scan ")
        print()

        start_time = time.time()
        start_dt = datetime.datetime.now()

        scan(args)

        elapsed = time.time() - start_time
        end_dt = datetime.datetime.now()

        print(f"\n{colored('[+]', 'yellow')} Scan started at: {start_dt.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{colored('[+]', 'yellow')} Scan ended at:   {end_dt.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{colored('[+]', 'yellow')} Time taken:      {elapsed:.2f} seconds\n")
        separator(" Scan Done! ")
        print()

    except KeyboardInterrupt:
        print(f"\n\n{colored('[!]', 'red')} Ctrl-C detected, stopping...")
        sys.exit(130)
    finally:
        # Always restore cursor
        print("\033[?25h", end="")


if __name__ == "__main__":
    main()
