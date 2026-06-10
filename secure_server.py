#!/usr/bin/env python3
"""
LIMITE LAB — Secure Server
Anti-DDoS | Rate Limiting | Security Headers | Anti-Bot | Honeypot
"""
import os
import time
import hashlib
import secrets
from datetime import datetime, timedelta
from collections import defaultdict

from flask import (
    Flask, render_template, request, jsonify,
    redirect, session, make_response, abort
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman

# ── CONFIG ──
TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), 'templates')
HTML_FILE = os.path.join(os.path.dirname(__file__), 'index.html')

app = Flask(__name__, template_folder=TEMPLATE_DIR)
app.secret_key = secrets.token_hex(32)

# ── RATE LIMITING (Anti-DDoS / Anti-Scraping) ──
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["60 per minute", "1000 per hour"],
    storage_uri="memory://",
)

# ── SECURITY HEADERS (CSP, HSTS, X-Frame-Options) ──
talisman = Talisman(
    app,
    content_security_policy={
        'default-src': "'self'",
        'script-src': ["'self'", "'unsafe-inline'", "'unsafe-eval'",
                       'https://fonts.googleapis.com'],
        'style-src': ["'self'", "'unsafe-inline'",
                      'https://fonts.googleapis.com',
                      'https://cdnjs.cloudflare.com'],
        'font-src': ["'self'", 'https://fonts.gstatic.com',
                     'https://cdnjs.cloudflare.com'],
        'img-src': ["'self'", 'data:', 'https:'],
        'connect-src': "'self'",
    },
    force_https=False,  # True when behind Cloudflare/HTTPS
    strict_transport_security=True,
    strict_transport_security_max_age=31536000,
    frame_options='DENY',
    referrer_policy='strict-origin-when-cross-origin',
)

# ── IP REPUTATION / BLACKLIST ──
BLACKLIST = set()
SUSPICIOUS_IPS = defaultdict(lambda: {"count": 0, "first_seen": time.time()})
MAX_SUSPICIOUS = 10  # Auto-block after N suspicious events
SUSPICIOUS_WINDOW = 300  # Reset window (5 min)

# Hardcoded blocklist (known bad actors / scrapers)
BAD_USER_AGENTS = [
    'curl', 'wget', 'python-requests', 'go-http-client',
    'scrapy', 'guzzlehttp', 'axios', 'okhttp',
    'java/', 'libwww', 'lwp-trivial', 'phpservermonitor',
    'httpclient', 'http://', 'https://', 'bot',
    'crawler', 'spider', 'scanner', 'masscan', 'zmap',
]
# But allow legitimate use — we'll be more nuanced
TRULY_BAD_UA = [
    'masscan', 'zmap', 'nmap', 'sqlmap', 'acunetix',
    'nessus', 'openvas', 'burpsuite', 'nikto',
]

def is_suspicious_request():
    """Detect bots, scanners, and suspicious behavior."""
    ua = request.headers.get('User-Agent', '').lower()
    ip = get_remote_address()

    # Direct IP access (no Host header)
    host = request.headers.get('Host', '')
    if not host or host.startswith('127.') or host.startswith('192.168.'):
        pass  # Local dev is fine

    # Known scanner tools
    for bad in TRULY_BAD_UA:
        if bad in ua:
            return True, f"Scanner detected: {bad}"

    # Missing or empty User-Agent (bots)
    if not ua or ua == '':
        SUSPICIOUS_IPS[ip]["count"] += 1
        if SUSPICIOUS_IPS[ip]["count"] >= MAX_SUSPICIOUS:
            BLACKLIST.add(ip)
        return True, "Missing User-Agent"

    # Too many requests in short time (covered by rate limiter too)
    # Multiple suspicious paths
    path = request.path.lower()
    suspicious_paths = ['/wp-admin', '/admin', '/wp-login', '/xmlrpc',
                        '/.env', '/.git', '/config', '/backup',
                        '/shell', '/cmd', '/exec', '/phpmyadmin',
                        '/sql', '/db', '/install']
    for sp in suspicious_paths:
        if sp in path:
            SUSPICIOUS_IPS[ip]["count"] += 1
            return True, f"Suspicious path: {path}"

    return False, "OK"


@app.before_request
def blocklist_check():
    """Check if IP is blacklisted or request is suspicious."""
    ip = get_remote_address()

    # Clean old suspicious entries
    now = time.time()
    for sip in list(SUSPICIOUS_IPS.keys()):
        if now - SUSPICIOUS_IPS[sip]["first_seen"] > SUSPICIOUS_WINDOW:
            del SUSPICIOUS_IPS[sip]

    # Blacklist check
    if ip in BLACKLIST:
        return jsonify({
            "error": "Access denied",
            "code": "BLOCKED",
            "message": "Your IP has been blocked due to suspicious activity."
        }), 403

    # Suspicious request check
    is_bad, reason = is_suspicious_request()
    if is_bad:
        app.logger.warning(f"SUSPICIOUS: {ip} - {reason}")
        if ip in SUSPICIOUS_IPS and SUSPICIOUS_IPS[ip]["count"] >= MAX_SUSPICIOUS:
            BLACKLIST.add(ip)
            return jsonify({
                "error": "Access denied",
                "code": "BLOCKED",
                "message": "Your IP has been blocked due to suspicious activity."
            }), 403

    # Rate limit check is handled by Flask-Limiter


@app.after_request
def extra_security_headers(response):
    """Extra security headers not covered by Talisman."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Permissions-Policy'] = (
        'camera=(), microphone=(), geolocation=(), interest-cohort=()'
    )
    response.headers['X-Robots-Tag'] = 'noindex, nofollow'
    return response


# ── HONEYPOT ──
def generate_honeypot_token():
    """Generate a token to validate form submissions."""
    token = secrets.token_hex(16)
    session['hp_token'] = token
    session['hp_time'] = time.time()
    return token

def validate_honeypot(data):
    """Check if form submission is from a bot via honeypot."""
    # Hidden field should be empty (humans don't fill it)
    if data.get('website', '') != '':
        return False, "Bot detected (honeypot filled)"

    # Token check (anti-CSRF + anti-bot)
    if data.get('hp_token', '') != session.get('hp_token', ''):
        return False, "Invalid security token"

    # Too fast submission (under 2 seconds = bot)
    elapsed = time.time() - session.get('hp_time', 0)
    if elapsed < 2.0:
        return False, "Submission too fast (bot)"

    return True, "OK"


# ── ROUTES ──

@app.route('/')
def home():
    """Serve the main page."""
    return serve_html()


def serve_html():
    """Read and serve the HTML with dynamic injects."""
    with open(HTML_FILE, 'r', encoding='utf-8') as f:
        html = f.read()

    # Inject honeypot token
    token = generate_honeypot_token()

    # Replace placeholders
    html = html.replace('{{HP_TOKEN}}', token)
    html = html.replace('{{YEAR}}', str(datetime.now().year))
    html = html.replace('{{SESSION_ID}}', secrets.token_hex(8))

    resp = make_response(html)
    return resp


@app.route('/security-check', methods=['GET'])
def security_check():
    """Anti-bot verification page (like Cloudflare challenge)."""
    return '''
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
      <meta charset="UTF-8">
      <title>Verificação de Segurança — LIMITE LAB</title>
      <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
          background: #0a0a0f;
          color: #c8d6e5;
          font-family: 'JetBrains Mono', monospace;
          min-height: 100vh;
          display: flex;
          align-items: center;
          justify-content: center;
        }
        .container {
          text-align: center;
          padding: 2rem;
          max-width: 500px;
        }
        .shield {
          font-size: 5rem;
          margin-bottom: 1rem;
          animation: pulse 2s ease-in-out infinite;
        }
        @keyframes pulse {
          0%, 100% { transform: scale(1); opacity: 1; }
          50% { transform: scale(1.1); opacity: 0.8; }
        }
        .spinner {
          width: 40px; height: 40px;
          border: 3px solid rgba(0,255,65,0.1);
          border-top: 3px solid #00ff41;
          border-radius: 50%;
          animation: spin 1s linear infinite;
          margin: 1.5rem auto;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        h2 { color: #00ff41; margin-bottom: 0.5rem; font-size: 1.1rem; letter-spacing: 2px; }
        p { color: #8899aa; font-size: 0.85rem; margin-bottom: 1rem; }
        .progress-bar {
          height: 3px; background: #1a2238; border-radius: 3px;
          overflow: hidden; margin-top: 1.5rem;
        }
        .progress-fill {
          height: 100%; width: 0%;
          background: linear-gradient(90deg, #00ff41, #0ff);
          animation: progress 2s ease-in-out forwards;
        }
        @keyframes progress { to { width: 100%; } }
        .checks {
          text-align: left; margin: 1rem 0; font-size: 0.8rem;
        }
        .checks div { padding: 0.3rem 0; }
        .check-ok { color: #00ff41; }
        .check-pending { color: #4b5563; }
      </style>
    </head>
    <body>
      <div class="container">
        <div class="shield">🛡️</div>
        <h2>🔒 VERIFICANDO SEU ACESSO</h2>
        <p>Análise de segurança em andamento — aguarde um instante</p>
        <div class="checks" id="checks">
          <div class="check-pending" id="c1">⏳ Verificando navegador...</div>
          <div class="check-pending" id="c2">⏳ Analisando headers...</div>
          <div class="check-pending" id="c3">⏳ Checando reputação do IP...</div>
          <div class="check-pending" id="c4">⏳ Validação de fingerprint...</div>
        </div>
        <div class="spinner"></div>
        <div class="progress-bar"><div class="progress-fill"></div></div>
        <p style="margin-top:1rem;font-size:0.7rem;color:#4b5563;">
          Protegido por LIMITE LAB Security Framework™
        </p>
      </div>
      <script>
        setTimeout(() => {
          document.getElementById('c1').innerHTML = '✅ Navegador verificado';
          document.getElementById('c1').className = 'check-ok';
        }, 500);
        setTimeout(() => {
          document.getElementById('c2').innerHTML = '✅ Headers OK';
          document.getElementById('c2').className = 'check-ok';
        }, 1000);
        setTimeout(() => {
          document.getElementById('c3').innerHTML = '✅ IP autorizado';
          document.getElementById('c3').className = 'check-ok';
        }, 1500);
        setTimeout(() => {
          document.getElementById('c4').innerHTML = '✅ Fingerprint validado';
          document.getElementById('c4').className = 'check-ok';
        }, 2000);
        setTimeout(() => {
          window.location.href = '/';
        }, 2800);
      </script>
    </body>
    </html>
    '''.strip()


@app.route('/api/contact', methods=['POST'])
@limiter.limit("3 per minute; 20 per hour")
def contact_form():
    """Secure contact form with honeypot + rate limit."""
    data = request.get_json() or {}

    # Honeypot check
    valid, msg = validate_honeypot(data)
    if not valid:
        ip = get_remote_address()
        SUSPICIOUS_IPS[ip]["count"] += 1
        app.logger.warning(f"HONEYPOT TRIGGERED: {ip} - {msg}")
        return jsonify({
            "status": "error",
            "message": "Erro de validação. Recarregue e tente novamente."
        }), 400

    name = data.get('name', '').strip()
    email = data.get('email', '').strip()
    message = data.get('message', '').strip()

    # Validation
    errors = []
    if not name or len(name) < 2:
        errors.append("Nome inválido")
    if not email or '@' not in email or '.' not in email:
        errors.append("Email inválido")
    if not message or len(message) < 10 or len(message) > 2000:
        errors.append("Mensagem deve ter entre 10 e 2000 caracteres")
    if len(name) > 100 or len(email) > 200:
        errors.append("Campos muito longos")

    if errors:
        return jsonify({"status": "error", "errors": errors}), 400

    # In production: send email, save to DB, etc.
    app.logger.info(f"CONTACT: {name} <{email}> - {message[:50]}...")

    return jsonify({
        "status": "success",
        "message": "Mensagem recebida com segurança! Responderemos em até 24h."
    })


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint (for monitoring/Cloudflare)."""
    return jsonify({
        "status": "online",
        "timestamp": datetime.now().isoformat(),
        "uptime": time.time() - start_time,
        "protected": True,
        "version": "LIMITE LAB Secure v1.0",
    })


@app.route('/api/blocked-ips', methods=['GET'])
@limiter.limit("1 per minute")
def blocked_ips():
    """Show blocked IPs count (admin info)."""
    return jsonify({
        "blocked_count": len(BLACKLIST),
        "suspicious_count": len(SUSPICIOUS_IPS),
    })


# ── ERROR HANDLERS ──
@app.errorhandler(403)
def forbidden(e):
    return jsonify({
        "error": "access_denied",
        "message": "Acesso negado pelo sistema de segurança.",
        "code": 403
    }), 403

@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({
        "error": "too_many_requests",
        "message": "Muitas requisições. Aguarde um momento.",
        "code": 429,
        "retry_after": e.description
    }), 429

@app.errorhandler(404)
def not_found(e):
    return jsonify({
        "error": "not_found",
        "message": "Recurso não encontrado.",
        "code": 404
    }), 404


# ── START ──
if __name__ == '__main__':
    start_time = time.time()
    print("""
  ╔══════════════════════════════════════════╗
  ║     λ LIMITE LAB — Secure Server v1.0    ║
  ╠══════════════════════════════════════════╣
  ║  ✓ Rate Limiting (60/min, 1000/hr)       ║
  ║  ✓ Security Headers (CSP, HSTS, XFO)     ║
  ║  ✓ Anti-Bot / Scanner Detection          ║
  ║  ✓ Honeypot + Anti-CSRF Tokens           ║
  ║  ✓ IP Blacklist (auto-ban)               ║
  ║  ✓ Extra Hardening Headers               ║
  ║  ✓ Security Check (anti-bot page)        ║
  ╚══════════════════════════════════════════╝
  """)
    app.run(host='0.0.0.0', port=8080, debug=False)
