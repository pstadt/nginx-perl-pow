package ProofOfWork;

# Copyright (c) 2026 Oliver Paukstadt
#
# This library is free software; you can redistribute it and/or modify
# it under the same terms as Perl itself.
#
# Based on Plack::Middleware::ProofOfWork by Oliver Paukstadt,
# licensed under the same terms as Perl itself.

# =============================================================================
# ProofOfWork.pm - nginx Perl module for Proof-of-Work bot protection
#
# Mirrors the logic of Plack::Middleware::ProofOfWork v0.24.
#
# IMPORTANT - why internal_redirect, not DECLINED:
#   The nginx Perl module only supports *content handlers*.  A `perl` directive
#   in a location block completely owns the content phase - it is impossible to
#   combine it with proxy_pass in the same location.  Therefore this handler
#   uses $r->internal_redirect('@backend') to hand the request to a separate
#   named internal location that carries the proxy_pass directive.
#
# Required nginx.conf layout:
#
#   location / {
#       try_files /dev/null @pow_gate;
#   }
#   location @pow_gate {
#       perl ProofOfWork::handler;
#   }
#   location @backend {
#       internal;
#       proxy_pass http://127.0.0.1:8080;
#       ...
#   }
#
# Configuration (top of this file):
#   $DIFFICULTY      - leading hex zeros required (supports fractions, e.g. 4.5)
#   $COOKIE_NAME     - cookie name
#   $COOKIE_DURATION - cookie validity in days
# =============================================================================

use strict;
use warnings;

use nginx;
use Digest::SHA  qw(sha256_hex);
use MIME::Base64 qw(decode_base64);

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------
our $DIFFICULTY      = 4;
our $COOKIE_NAME     = 'pow';
our $COOKIE_DURATION = 5;          # days

# Timestamp window: round epoch down to multiples of this value so the
# challenge stays stable within the cookie validity period.
our $TIMESTAMP_WINDOW = 86400 * $COOKIE_DURATION;

# Optional: path to external HTML template.  Leave empty to use the
# built-in template.  The placeholder <!-- POW_JAVASCRIPT --> will be
# replaced with the JS API + solver.
our $HTML_FILE = '';

# -----------------------------------------------------------------------------
# Public nginx handler
# -----------------------------------------------------------------------------

sub handler {
    my $r = shift;

    # nginx map $http_user_agent $pow_skip in nginx.conf sets this to '1'
    # for whitelisted bots - skip the challenge and go straight to backend.
    my $skip = $r->variable('pow_skip') // '0';
    if ($skip eq '1') {
        $r->internal_redirect('@backend');
        return OK;
    }

    my $cookie = _get_cookie($r);

    if (defined $cookie && length $cookie) {
        if (_verify_pow($r, $cookie)) {
            # Valid proof-of-work - forward to backend
            $r->internal_redirect('@backend');
            return OK;
        }
        # Invalid / tampered cookie - serve a fresh challenge
    }

    # No valid token - serve the HTML challenge page
    _serve_challenge($r);
    return OK;
}

# -----------------------------------------------------------------------------
# Cookie helpers
# -----------------------------------------------------------------------------

sub _get_cookie {
    my ($r) = @_;
    my $cookies = $r->header_in('Cookie') // '';
    if ($cookies =~ /(?:^|;\s*)\Q$COOKIE_NAME\E=([^;]+)/) {
        return $1;
    }
    return undef;
}

# -----------------------------------------------------------------------------
# Source value (mirrors _get_source_value in the Plack middleware)
# -----------------------------------------------------------------------------

sub _source_value {
    my ($r) = @_;
    my $ua   = $r->header_in('User-Agent')      // 'Unknown';
    my $lang = $r->header_in('Accept-Language') // 'Empty';
    my $host = $r->header_in('Host')            // 'Unknown';

    my $now = time();
    my $ts  = $now - ($now % $TIMESTAMP_WINDOW);

    return "$ua|$ts|$lang|$host";
}

# -----------------------------------------------------------------------------
# Proof-of-Work verification (mirrors _verify_proof_of_work in Plack module)
# -----------------------------------------------------------------------------

sub _verify_pow {
    my ($r, $cookie_val) = @_;

    my $nonce;
    eval { $nonce = decode_base64($cookie_val) };
    return 0 if $@;
    return 0 unless defined $nonce && length $nonce;

    my $source = _source_value($r);
    my $hash   = sha256_hex("$source:$nonce");

    return _has_leading_zeros($hash, $DIFFICULTY);
}

# Supports integer and fractional difficulty (e.g. 4.5), exactly as in the
# Plack middleware.
sub _has_leading_zeros {
    my ($hash, $difficulty) = @_;

    my $full     = int($difficulty);
    my $fraction = $difficulty - $full;

    return 0 unless substr($hash, 0, $full) eq ('0' x $full);

    if ($fraction > 0) {
        my $hex_val   = hex(substr($hash, $full, 1));
        my $threshold = 16 - int(16 * $fraction);
        return 0 unless $hex_val < $threshold;
    }

    return 1;
}

# -----------------------------------------------------------------------------
# Challenge page
# -----------------------------------------------------------------------------

sub _serve_challenge {
    my ($r) = @_;

    my $source = _source_value($r);
    # Escape for safe embedding in a JS string literal
    (my $safe = $source) =~ s/\\/\\\\/g;
    $safe =~ s/"/\\"/g;

    my $html = _build_html($safe);

    $r->header_out('Content-Type',    'text/html; charset=utf-8');
    $r->header_out('X-Proof-of-Work', 'required');
    $r->header_out('Cache-Control',   'no-store');
    $r->send_http_header();
    $r->print($html);
}

sub _build_html {
    my ($source_value) = @_;

    my $js = _js_api($source_value) . _pow_js();
    my $tpl = _html_template();
    $tpl =~ s/<!-- POW_JAVASCRIPT -->/$js/;
    return $tpl;
}

# JS API prefix injected before the solver (mirrors the Plack middleware)
sub _js_api {
    my ($source_value) = @_;
    return <<"JSAPI";
// === ProofOfWork nginx API ===================================================
const DIFFICULTY      = $DIFFICULTY;
const POW_COOKIE_NAME = '$COOKIE_NAME';
const COOKIE_DURATION = $COOKIE_DURATION;

function getSourceValue() { return "$source_value"; }
// =============================================================================
JSAPI
}

# Client-side PoW solver (SubtleCrypto SHA-256, no external dependencies)
sub _pow_js { return <<'POWJS' }
// Plack::Middleware::ProofOfWork - pow.js
// 
// This script is loaded by the middleware and automatically receives
// the following API (as a prefix before this code):
//
// Constants:
//   - DIFFICULTY        (Number): difficulty, e.g. 4 or 4.5
//   - POW_COOKIE_NAME   (String): cookie name
//   - COOKIE_DURATION   (Number): cookie validity in days
//
// Functions:
//   - getSourceValue()  (Function): returns source value for PoW
//
// See JAVASCRIPT_API.md for complete API documentation.
// ============================================================================

function updateStatus(message) {
  const status = document.getElementById('status');
  if (status) {
    status.textContent = message;
  }
  console.log(message);
}

async function sha256(message) {
  const msgBuffer = new TextEncoder().encode(message);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

function hasLeadingZeros(hash, full, div) {
  if (hash.startsWith('0'.repeat(full))) {
    var hexValue = parseInt(hash[full], 16);
    return hexValue < div;
  }
  return false;
}

function setCookie(name, value, days) {
  const date = new Date();
  date.setTime(date.getTime() + (days * 24 * 60 * 60 * 1000));
  const expires = 'expires=' + date.toUTCString();
  document.cookie = name + '=' + value + ';' + expires + ';path=/;SameSite=Strict';
}

async function computeProofOfWork() {
  const SOURCE_VALUE = getSourceValue();
  let nonce = 0;
  let hash = '';
  
  updateStatus('Computing proof of work (difficulty: ' + DIFFICULTY + ')...');
  const startTime = Date.now();
  
  const full = parseInt(DIFFICULTY);
  const div = 16 - (16 * (DIFFICULTY - full));
  
  while (true) {
    const input = SOURCE_VALUE + ':' + nonce;
    hash = await sha256(input);
    
    if (hasLeadingZeros(hash, full, div)) {
      const duration = ((Date.now() - startTime) / 1000).toFixed(2);
      updateStatus('Proof of work found! (Duration: ' + duration + 's)');
      console.log('Proof of Work found!');
      console.log('Nonce: ' + nonce);
      console.log('Hash: ' + hash);
      console.log('Duration: ' + duration + 's');
      
      return btoa(nonce.toString());
    }
    
    nonce++;
    
    if (nonce % 50000 === 0) {
      updateStatus('Computing... (' + nonce.toLocaleString() + ' attempts)');
      console.log('Attempts: ' + nonce + '...');
      // Give browser time for UI updates
      await new Promise(resolve => setTimeout(resolve, 0));
    }
  }
}

// Main function
(async function() {
  try {
    await new Promise(resolve => setTimeout(resolve, 50));
    const powToken = await computeProofOfWork();
    setCookie(POW_COOKIE_NAME, powToken, COOKIE_DURATION);
    
    updateStatus('Verification complete. Reloading...');
    console.log('Cookie set, reloading page...');
    
    setTimeout(function() {
      window.location.reload();
    }, 100);
    
  } catch (error) {
    console.error('Error during Proof of Work:', error);
    updateStatus('Error: ' + error.message);
  }
})();
POWJS

sub _html_template {
    if ($HTML_FILE && -r $HTML_FILE) {
        open my $fh, '<:encoding(UTF-8)', $HTML_FILE or die "Cannot read $HTML_FILE: $!";
        return do { local $/; <$fh> };
    }
    return <<'HTML';
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Proof of Work</title>
  <style>
    body {
      margin: 0;
      overflow: hidden;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      display: flex;
      justify-content: center;
      align-items: center;
      height: 100vh;
    }
    .spinner-container {
      text-align: center;
      color: white;
    }
    .spinner {
      width: 100px;
      height: 100px;
      border: 8px solid rgba(255, 255, 255, 0.3);
      border-top: 8px solid white;
      border-radius: 50%;
      animation: spin 1s linear infinite;
      margin: 0 auto 20px;
    }
    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
    h1 {
      font-size: 24px;
      font-weight: 300;
      margin: 0;
    }
    .status {
      margin-top: 10px;
      font-size: 14px;
      opacity: 0.8;
    }
    .repo-link {
      position: fixed;
      bottom: 15px;
      left: 15px;
      font-size: 14px;
      color: white;
      opacity: 0.8;
      text-decoration: none;
    }
    .repo-link:hover {
      opacity: 1;
    }
    <!-- POW_CSS -->
  </style>
</head>
<body>
  <div class="spinner-container">
    <div class="spinner"></div>
    <h1>Verifying your browser...</h1>
    <div class="status" id="status">Starting proof of work...</div>
  </div>
  <a href="https://github.com/pstadt/Plack-Middleware-ProofOfWork" class="repo-link">Plack::Middleware::ProofOfWork</a>

<script>
<!-- POW_JAVASCRIPT -->
</script>
</body>
</html>
HTML
}

1;
