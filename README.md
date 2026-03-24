# nginx-perl-pow

Bot-Schutz für nginx über das `ngx_http_perl_module`, portiert von
[Plack::Middleware::ProofOfWork](https://metacpan.org/dist/Plack-Middleware-ProofOfWork).

Bevor ein Browser Zugriff erhält, muss er per JavaScript ein SHA-256-Rätsel
lösen (Proof of Work). Bekannte Bots (Suchmaschinen, CI-Systeme, Git-Clients
usw.) werden über einen nginx `map`-Block per User-Agent oder URL-Muster
ausgenommen.

## Funktionsweise

```
Request
  │
  ▼
nginx map $http_user_agent → $pow_skip
  │
  ├─ $pow_skip == 1  ─────────────────────► @backend (direkt)
  │
  └─ $pow_skip == 0
       │
       ▼
  location @pow_gate  →  ProofOfWork::handler (Perl)
       │
       ├─ Cookie vorhanden + gültig? ──────► internal_redirect @backend
       │
       └─ kein / ungültiges Cookie
            │
            ▼
       Challenge-HTML + pow.js ausliefern (return OK)
            │
            ▼  Browser löst SHA-256-Rätsel (~65k Versuche bei difficulty=4)
            │
            ▼
       Cookie setzen → Seite neu laden → Cookie gültig → @backend
```

### Algorithmus (identisch mit der Plack-Middleware)

1. **Source-Value** = `"<User-Agent>|<gerundeter Timestamp>|<Accept-Language>|<Host>"`
   Der Timestamp wird auf das Cookie-Fenster (Standard: 5 Tage) gerundet,
   damit die Challenge innerhalb der Gültigkeitsdauer stabil bleibt.

2. **Hash** = `sha256( source_value . ":" . nonce )`

3. **Bedingung**: Hash beginnt mit `DIFFICULTY` führenden Hex-Nullen.
   Fraktionale Difficulty (z.B. `4.5`) wird unterstützt.

4. **Cookie** = `Base64( nonce.toString() )`

## Verzeichnisstruktur

```
nginx-perl-pow/
├── nginx/
│   └── nginx.conf       # nginx-Konfiguration mit map-Block und Location-Setup
└── perl/
    └── ProofOfWork.pm   # Perl-Handler inkl. eingebetteter HTML/JS-Templates
```

HTML und JS stammen unverändert aus dem Original-Paket
`Plack-Middleware-ProofOfWork-0.24` (`share/challenge.html`, `share/pow.js`).

## Voraussetzungen

nginx muss mit `ngx_http_perl_module` gebaut worden sein:

```sh
# Prüfen
nginx -V 2>&1 | grep -o 'http_perl_module'

# Debian/Ubuntu
apt install nginx-extras

# Aus dem Quellcode
./configure --with-http_perl_module ...
```

Perl-Abhängigkeiten (`Digest::SHA` und `MIME::Base64` sind Core-Module):

```sh
perl -e 'use Digest::SHA; use MIME::Base64; print "OK\n"'
```

## Installation

```sh
# 1. Perl-Modul
cp perl/ProofOfWork.pm /etc/nginx/perl/

# 2. nginx-Konfiguration anpassen (server_name, proxy_pass-Ziel)
#    und einbinden
cp nginx/nginx.conf /etc/nginx/nginx.conf

# 3. Syntax prüfen und neu laden
nginx -t && nginx -s reload
```

## Konfiguration

Alle Einstellungen stehen am Anfang von `ProofOfWork.pm`:

```perl
our $DIFFICULTY      = 4;    # führende Hex-Nullen (Fraktionen möglich, z.B. 4.5)
our $COOKIE_NAME     = 'pow';
our $COOKIE_DURATION = 5;    # Tage
```

Optionaler Pfad zu einem externen HTML-Template (sonst wird das eingebettete
Original verwendet):

```perl
our $HTML_FILE = '/etc/nginx/pow/challenge.html';
```

### Bot-/Client-Whitelist

Die Whitelist wird ausschließlich in `nginx.conf` gepflegt — `ProofOfWork.pm`
muss dafür nicht angefasst werden.

**User-Agent-basiert** (im `map`-Block):

```nginx
map $http_user_agent $pow_skip {
    default          0;
    ~*Googlebot      1;
    ~*bingbot        1;
    ~*^git/          1;   # Git-Clients
    # ...weitere Einträge
}
```

**Pfad-basiert** (für Git Smart HTTP, unabhängig vom Client):

```nginx
location ~ ^/.+\.git/(info/refs|git-upload-pack|git-receive-pack)$ {
    try_files $uri @backend;
}
```

### Difficulty-Richtwerte

| Difficulty | Ø Versuche  | Ø Zeit (modernes Gerät) |
|------------|-------------|-------------------------|
| 3          | ~4 000      | < 0,1 s                 |
| 4          | ~65 000     | ~0,5–1 s                |
| 4.5        | ~185 000    | ~1–2 s                  |
| 5          | ~1 000 000  | ~5–15 s                 |

## Hinweise

- **Keine DNS-Verifizierung** für Bots: Die Whitelist basiert ausschließlich
  auf User-Agent bzw. URL-Muster (`bot_verification_level=1` der Plack-Middleware).
- **IP-Auflösung** ist bewusst weggelassen.
- **TLS**: In Produktion sollte das `Secure`-Flag im Cookie ergänzt werden
  (`_get_cookie` bzw. `_serve_challenge` in `ProofOfWork.pm`).
