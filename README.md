# PHPVerse

PHP presence & version fingerprint scanner. Stdlib-only Python 3, no
external dependencies.

Detects whether a site runs PHP and tries to determine its version from
several independent signals (HTTP headers, cookies, exposed `phpinfo()`,
the `expose_php` easter egg, error pages, CMS fingerprints), then checks the
found branch against PHP's support lifecycle and a small list of known
issues. Also tests whether a php-fpm (FastCGI) is exposed and looks for
forgotten sensitive files (`.env`, `.git`, `wp-config` backups...).

Companion of [Webverse](https://forgejo.london.li/London088/Webverse).

> **Authorized use only.** Only scan hosts you own or have written
> permission to test. Results are heuristics: verify manually before
> acting on them.

![Demo: own local machine (127.0.0.1)](docs/demo.gif)
*Recorded on my own machine: disposable local PHP/php-fpm servers, with a
`phpinfo()` deliberately exposed. The kernel version is masked ("…").*

## What it looks for

| Signal | Example |
|---|---|
| Headers | `X-Powered-By: PHP/8.3.6`, `Server` (mod_php, phusion) |
| Distro stack | `Server: nginx/1.24.0 (Ubuntu)` → PHP 8.3 likely (low confidence) |
| Cookies | `PHPSESSID`, missing `HttpOnly`/`Secure` flags |
| Error leaks | `display_errors` on, server paths in the page |
| `phpinfo()` | exposed page, version read directly |
| `expose_php` | PHP logo served via the magic string (older versions only — not observed working on PHP 8.3) |
| CMS | WordPress (and its minimum required PHP version), Drupal, Joomla, Magento, PrestaShop, phpBB, MediaWiki, Laravel, Symfony, phpMyAdmin, Nextcloud |
| Sensitive files | `.env`, `.git/HEAD`, `composer.json/.lock`, `wp-config` backups, phpMyAdmin, Adminer, PHPUnit `eval-stdin.php`, Laravel logs, Symfony profiler, `server-status`, `php-fpm-status` |
| php-fpm | reachable FastCGI ports 9000/9001 |

The found version is checked against the official support lifecycle (end of
life) and a list of notable CVEs (CVE-2012-1823, CVE-2019-11043,
CVE-2024-4577...). Windows-only CVEs are only flagged when a Windows stack
(Win32/Win64, IIS) is detected. Distro packages backport fixes without
changing the version number: a flagged CVE can be a false positive, and the
tool says so.

## Requirements

Python 3.8+, stdlib only.

## Usage

```sh
python3 phpverse.py example.com
python3 phpverse.py https://example.com -p 443,8443
python3 phpverse.py -f targets.txt --json
```

## Options

```
usage: phpverse.py [-h] [-f FILE] [-p PORTS] [-t TIMEOUT] [-w WORKERS]
                   [--fpm-ports FPM_PORTS] [--json] [--no-color]
                   [targets ...]

positional arguments:
  targets               host, IP or URL (https://example.com)

options:
  -h, --help            show this help message and exit
  -f FILE, --file FILE  file with one target per line (# comments allowed)
  -p PORTS, --ports PORTS
                        comma-separated web ports to try (default 443,80)
  -t TIMEOUT, --timeout TIMEOUT
                        per-request timeout seconds (default 5)
  -w WORKERS, --workers WORKERS
                        concurrent probes per host (default 8)
  --fpm-ports FPM_PORTS
                        ports to test for exposed php-fpm/FastCGI (default
                        9000,9001; use '' to skip)
  --json                machine-readable JSON output (no banner/colors)
  --no-color            disable colors
```

## License

All rights reserved. © 2026 London088. Source is published for review and
transparency; no license to use, copy, modify or redistribute is granted.
