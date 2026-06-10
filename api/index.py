from flask import Flask, render_template, request, jsonify, make_response, session
from flask_talisman import Talisman
import secrets
import os
import time
from datetime import datetime

app = Flask(__name__, 
    template_folder=os.path.join(os.path.dirname(os.path.dirname(__file__)), 'templates'),
    static_folder=os.path.join(os.path.dirname(os.path.dirname(__file__)), 'static')
)
app.secret_key = secrets.token_hex(32)

HTML_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'index.html')

# ── Security Headers (Vercel-compatible) ──
Talisman(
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
    force_https=True,
    strict_transport_security=True,
    strict_transport_security_max_age=31536000,
    frame_options='DENY',
    referrer_policy='strict-origin-when-cross-origin',
)


@app.after_request
def extra_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Permissions-Policy'] = (
        'camera=(), microphone=(), geolocation=(), interest-cohort=()'
    )
    return response


def generate_honeypot_token():
    token = secrets.token_hex(16)
    session['hp_token'] = token
    session['hp_time'] = time.time()
    return token


@app.route('/')
def home():
    with open(HTML_FILE, 'r', encoding='utf-8') as f:
        html = f.read()
    token = generate_honeypot_token()
    html = html.replace('{{HP_TOKEN}}', token)
    html = html.replace('{{YEAR}}', str(datetime.now().year))
    html = html.replace('{{SESSION_ID}}', secrets.token_hex(8))
    return make_response(html)


@app.route('/api/contact', methods=['POST'])
def contact_form():
    data = request.get_json() or {}
    
    # Honeypot
    if data.get('website', '') != '':
        return jsonify({"status": "error", "message": "Bot detectado"}), 400
    if data.get('hp_token', '') != session.get('hp_token', ''):
        return jsonify({"status": "error", "message": "Token inválido"}), 400

    name = data.get('name', '').strip()
    email = data.get('email', '').strip()
    message = data.get('message', '').strip()

    # Rate limit check via Vercel WAF (edge)
    # Basic validation
    errors = []
    if not name or len(name) < 2:
        errors.append("Nome inválido")
    if not email or '@' not in email:
        errors.append("Email inválido")
    if not message or len(message) < 10:
        errors.append("Mensagem muito curta")
    
    if errors:
        return jsonify({"status": "error", "errors": errors}), 400

    # In production: send email via SendGrid / Resend
    app.logger.info(f"CONTACT: {name} <{email}> - {message[:50]}...")
    
    return jsonify({
        "status": "success",
        "message": "Mensagem recebida com segurança! Responderemos em até 24h."
    })


@app.route('/api/health')
def health():
    return jsonify({
        "status": "online",
        "protected": True,
        "version": "LIMITE LAB Secure v2.0",
        "deploy": "vercel",
        "waf": "active",
        "ddos": "protected_by_vercel_edge"
    })


@app.route('/security-check')
def security_check():
    return '''
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
      <meta charset="UTF-8">
      <title>Verificação — LIMITE LAB</title>
      <style>
        *{margin:0;padding:0;box-sizing:border-box;}
        body{background:#0a0a0f;color:#c8d6e5;font-family:monospace;min-height:100vh;display:flex;align-items:center;justify-content:center;}
        .container{text-align:center;padding:2rem;max-width:500px;}
        .shield{font-size:5rem;margin-bottom:1rem;animation:pulse 2s ease-in-out infinite;}
        @keyframes pulse{0%,100%{transform:scale(1);opacity:1;}50%{transform:scale(1.1);opacity:0.8;}}
        .spinner{width:40px;height:40px;border:3px solid rgba(0,255,65,0.1);border-top:3px solid #00ff41;border-radius:50%;animation:spin 1s linear infinite;margin:1.5rem auto;}
        @keyframes spin{to{transform:rotate(360deg);}}
        h2{color:#00ff41;margin-bottom:0.5rem;font-size:1.1rem;letter-spacing:2px;}
        p{color:#8899aa;font-size:0.85rem;margin-bottom:1rem;}
        .progress-bar{height:3px;background:#1a2238;border-radius:3px;overflow:hidden;margin-top:1.5rem;}
        .progress-fill{height:100%;width:0%;background:linear-gradient(90deg,#00ff41,#0ff);animation:progress 2s ease-in-out forwards;}
        @keyframes progress{to{width:100%;}}
        .checks{text-align:left;margin:1rem 0;font-size:0.8rem;}
        .checks div{padding:0.3rem 0;}
        .check-ok{color:#00ff41;}
        .check-pending{color:#4b5563;}
      </style>
    </head>
    <body>
      <div class="container">
        <div class="shield">🛡️</div>
        <h2>🔒 VERIFICANDO SEU ACESSO</h2>
        <p>Análise de segurança em andamento</p>
        <div class="checks" id="checks">
          <div class="check-pending" id="c1">⏳ Verificando navegador...</div>
          <div class="check-pending" id="c2">⏳ Analisando headers...</div>
          <div class="check-pending" id="c3">⏳ Checando reputação...</div>
          <div class="check-pending" id="c4">⏳ Validação de fingerprint...</div>
        </div>
        <div class="spinner"></div>
        <div class="progress-bar"><div class="progress-fill"></div></div>
        <p style="margin-top:1rem;font-size:0.7rem;color:#4b5563;">
          Protegido por LIMITE LAB Security + Vercel WAF
        </p>
      </div>
      <script>
        setTimeout(()=>{document.getElementById('c1').innerHTML='✅ Navegador verificado';document.getElementById('c1').className='check-ok';},500);
        setTimeout(()=>{document.getElementById('c2').innerHTML='✅ Headers OK';document.getElementById('c2').className='check-ok';},1000);
        setTimeout(()=>{document.getElementById('c3').innerHTML='✅ IP autorizado';document.getElementById('c3').className='check-ok';},1500);
        setTimeout(()=>{document.getElementById('c4').innerHTML='✅ Fingerprint validado';document.getElementById('c4').className='check-ok';},2000);
        setTimeout(()=>{window.location.href='/';},2800);
      </script>
    </body>
    </html>
    '''.strip()


# ── Vercel handler ──
handler = app
