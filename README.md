# nginx-perl-pow

Bot protection for nginx using the `ngx_http_perl_module`, ported from
[Plack::Middleware::ProofOfWork](https://metacpan.org/dist/Plack-Middleware-ProofOfWork).

Before a browser is granted access, it must solve a SHA-256 puzzle via
JavaScript (Proof of Work). Known bots (search engines, CI systems, Git
clients, etc.) are exempted via an nginx `map` block by User-Agent or
URL pattern.

## How it works

```
Request
  │
  ▼
nginx map $http_user_agent → $pow_skip
  │
  ├─ $pow_skip == 1  ─────────────────────► @backend (direct)
  │
  └─ $pow_skip == 0
       │
       ▼
  location @pow_gate  →  ProofOfWork::handler (Perl)
       │
       ├─ Cookie present + valid? ──────────► internal_redirect @backend
       │
       └─ no / invalid cookie
            │
            ▼
       Serve challenge HTML + pow.js (return OK)
            │
            ▼  Browser solves SHA-256 puzzle (~65k attempts at difficulty=4)
            │
            ▼
       Set cookie → reload page → cookie valid → @backend
```

### Algorithm (identical to the Plack middleware)

1. **Source value** = `"<User-Agent>|<rounded timestamp>|<Accept-Language>|<Host>"`
   The timestamp is rounded down to the cookie window (default: 5 days) so
   the challenge stays stable within the cookie validity period.

2. **Hash** = `sha256( source_value . ":" . nonce )`

3. **Condition**: hash starts with `DIFFICULTY` leading hex zeros.
   Fractional difficulty (e.g. `4.5`) is supported.

4. **Cookie** = `Base64( nonce.toString() )`

## File layout

```
nginx-perl-pow/
├── nginx/
│   └── nginx.conf       # nginx config: map block and location setup
└── perl/
    └── ProofOfWork.pm   # Perl handler with embedded HTML/JS templates
```

HTML and JS are taken verbatim from the original package
`Plack-Middleware-ProofOfWork-0.24` (`share/challenge.html`, `share/pow.js`).

## Requirements

nginx must be built with `ngx_http_perl_module`:

```sh
# Check
nginx -V 2>&1 | grep -o 'http_perl_module'

# Debian/Ubuntu
apt install nginx-extras

# From source
./configure --with-http_perl_module ...
```

Perl dependencies (`Digest::SHA` and `MIME::Base64` are core modules):

```sh
perl -e 'use Digest::SHA; use MIME::Base64; print "OK\n"'
```

## Installation

```sh
# 1. Perl module
cp perl/ProofOfWork.pm /etc/nginx/perl/

# 2. Adjust nginx config (server_name, proxy_pass target) and deploy
cp nginx/nginx.conf /etc/nginx/nginx.conf

# 3. Test and reload
nginx -t && nginx -s reload
```

## Configuration

All settings are at the top of `ProofOfWork.pm`:

```perl
our $DIFFICULTY      = 4;    # leading hex zeros (fractions supported, e.g. 4.5)
our $COOKIE_NAME     = 'pow';
our $COOKIE_DURATION = 5;    # days
```

Optional path to an external HTML template (otherwise the embedded original
is used):

```perl
our $HTML_FILE = '/etc/nginx/pow/challenge.html';
```

### Bot / client whitelist

The whitelist is maintained exclusively in `nginx.conf` — `ProofOfWork.pm`
does not need to be touched for this.

**User-Agent based** (in the `map` block):

```nginx
map $http_user_agent $pow_skip {
    default          0;
    ~*Googlebot      1;
    ~*bingbot        1;
    ~*^git/          1;   # Git CLI
    # ...add more as needed
}
```

**Path based** (for Git Smart HTTP, independent of the client):

```nginx
location ~ ^/.+\.git/(info/refs|git-upload-pack|git-receive-pack)$ {
    try_files $uri @backend;
}
```

### Difficulty reference

| Difficulty | Avg. attempts | Avg. time (modern device) |
|------------|---------------|---------------------------|
| 3          | ~4,000        | < 0.1 s                   |
| 4          | ~65,000       | ~0.5–1 s                  |
| 4.5        | ~185,000      | ~1–2 s                    |
| 5          | ~1,000,000    | ~5–15 s                   |

## Notes

- **No DNS verification** for bots: the whitelist is based solely on
  User-Agent or URL pattern (equivalent to `bot_verification_level=1`
  in the Plack middleware).
- **IP resolution** is intentionally omitted.
- **TLS**: in production, add the `Secure` flag to the cookie
  (in `_serve_challenge` in `ProofOfWork.pm`).
