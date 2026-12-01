from flask import Flask, render_template_string, request, redirect, url_for, make_response, session
from markupsafe import escape

app = Flask(__name__)
app.secret_key = 'super_secret_key_for_demo_exam'

# =====================================================================
# SECURITY MODE TOGGLE FOR EXAM DEMONSTRATION:
# False = Vulnerable baseline mode (Robot Framework tests -> FAIL)
# True  = Hardened mode after remediation (Robot Framework tests -> PASS)
# =====================================================================
SECURITY_MODE = False  # Change to True to enable hardened mode


@app.after_request
def add_security_headers(response):
    # VULNERABILITY #3b (Missing HTTP Security Headers / Clickjacking):
    # Add strict security headers when hardened mode is enabled
    if SECURITY_MODE:
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' 'unsafe-inline';"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


@app.route('/')
def index():
    return redirect(url_for('login'))


#  LOGIN PAGE (/login) 
@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        if username == 'farmer' and password == 'secret123':
            resp = make_response(redirect(url_for('dashboard', id=1)))

            # VULNERABILITY #2 (Insecure Session Cookies):
            # In vulnerable mode, the session cookie is issued without HttpOnly and Secure flags
            if SECURITY_MODE:
                resp.set_cookie(
                    'farm_session',
                    'secure_token_abc123',
                    httponly=True,
                    secure=True,
                    samesite='Lax'
                )
            else:
                resp.set_cookie(
                    'farm_session',
                    'insecure_token_abc123',
                    httponly=False,
                    secure=False
                )

            session['user'] = username
            session['allowed_farm_id'] = '1'
            return resp
        else:
            error = 'Forkert brugernavn eller adgangskode'

    return render_template_string('''
<!DOCTYPE html>
<html lang="da">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AgriTech | Login</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #eef2f6; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-card { background: white; padding: 40px; border-radius: 10px; box-shadow: 0 6px 20px rgba(0,0,0,0.08); width: 340px; }
        .logo { text-align: center; margin-bottom: 20px; }
        .logo h2 { color: #1B365D; margin: 0; font-size: 24px; }
        .logo span { color: #2e86de; font-size: 13px; letter-spacing: 1px; text-transform: uppercase; }
        label { display: block; margin-bottom: 6px; color: #444; font-size: 14px; font-weight: 600; }
        input { width: 100%; padding: 11px; margin-bottom: 18px; border: 1px solid #ccd4de; border-radius: 6px; box-sizing: border-box; font-size: 14px; }
        input:focus { outline: none; border-color: #2e86de; }
        button { width: 100%; background: #1B365D; color: white; border: none; padding: 12px; border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer; }
        button:hover { background: #132744; }
        .error { background: #fdecea; color: #c0392b; padding: 10px; border-radius: 5px; font-size: 13px; margin-bottom: 15px; text-align: center; }
        .hint { margin-top: 15px; font-size: 12px; color: #888; text-align: center; }
    </style>
</head>
<body>
    <div class="login-card">
        <div class="logo">
            <h2>AgriTech</h2>
            <span>IoT Climate & Management Portal</span>
        </div>
        {% if error %}<div class="error">{{ error }}</div>{% endif %}
        <form method="POST">
            <label>Brugernavn</label>
            <input type="text" name="username" placeholder="Indtast brugernavn" required>
            <label>Adgangskode</label>
            <input type="password" name="password" placeholder="Indtast adgangskode" required>
            <button type="submit">Log ind</button>
        </form>
        <div class="hint">Demo login: farmer / secret123</div>
    </div>
</body>
</html>
    ''', error=error)


#  FARM DASHBOARD (/dashboard) 
@app.route('/dashboard')
def dashboard():
    farm_id = request.args.get('id', '1')

    # VULNERABILITY #1 (Broken Access Control / IDOR):
    # In vulnerable mode (SECURITY_MODE = False), anyone can open /dashboard?id=2 without logging in
    if SECURITY_MODE:
        if 'user' not in session:
            return redirect(url_for('login'))
        if farm_id != session.get('allowed_farm_id'):
            return "403 Forbidden: Du har ikke adgang til denne stald.", 403

    farms_data = {
        '1': {'name': 'Sektion A - Slagtesvin (Viborg)', 'temp': '21.8 °C', 'vent': '68%', 'co2': '820 ppm'},
        '2': {'name': 'Sektion B - Smågrise (Hemmelig Kunde #2)', 'temp': '26.5 °C', 'vent': '45%', 'co2': '950 ppm'}
    }
    current_farm = farms_data.get(farm_id, farms_data['1'])

    return render_template_string('''
<!DOCTYPE html>
<html lang="da">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AgriTech | Dashboard</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #eef2f6; margin: 0; }
        header { background: #1B365D; color: white; padding: 16px 32px; display: flex; justify-content: space-between; align-items: center; }
        header h2 { margin: 0; font-size: 20px; }
        nav a { color: #d0e1f9; text-decoration: none; margin-left: 20px; font-size: 14px; }
        nav a:hover { color: white; }
        .container { max-width: 900px; margin: 30px auto; padding: 25px; background: white; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.05); }
        h3 { color: #1B365D; margin-top: 0; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-top: 20px; }
        .metric-card { background: #f8fafc; border: 1px solid #e2e8f0; border-left: 4px solid #2e86de; padding: 18px; border-radius: 6px; }
        .metric-title { font-size: 13px; color: #64748b; text-transform: uppercase; }
        .metric-val { font-size: 24px; font-weight: bold; color: #1e293b; margin-top: 6px; }
    </style>
</head>
<body>
    <header>
        <h2>AgriTech | Klimastyring</h2>
        <nav>
            <a href="/dashboard?id=1">Dashboard</a>
            <a href="/search">Søgning & Log</a>
            <a href="/logout">Log ud ({{ session.get('user', 'Gæst') }})</a>
        </nav>
    </header>
    <div class="container">
        <h3>{{ farm.name }} (ID: {{ farm_id }})</h3>
        <p style="color: #64748b; font-size: 14px;">Realtidsdata fra IoT-klimastyring</p>
        <div class="grid">
            <div class="metric-card">
                <div class="metric-title">Staldtemperatur</div>
                <div class="metric-val">{{ farm.temp }}</div>
            </div>
            <div class="metric-card">
                <div class="metric-title">Ventilation</div>
                <div class="metric-val">{{ farm.vent }}</div>
            </div>
            <div class="metric-card">
                <div class="metric-title">CO2 Niveau</div>
                <div class="metric-val">{{ farm.co2 }}</div>
            </div>
        </div>
    </div>
</body>
</html>
    ''', farm=current_farm, farm_id=farm_id)


#  SEARCH & SENSOR LOG PAGE (/search)
@app.route('/search', methods=['GET'])
def search():
    if SECURITY_MODE and 'user' not in session:
        return redirect(url_for('login'))

    query = request.args.get('q', '')

    # VULNERABILITY #3a (Reflected XSS):
    # In vulnerable mode, user input is rendered directly into HTML without escaping
    if SECURITY_MODE:
        safe_query = escape(query)
        result_html = f"<p>Søgeresultat for: <strong>{safe_query}</strong> — Ingen alarmer fundet.</p>" if query else ""
    else:
        result_html = f"<p>Søgeresultat for: <strong>{query}</strong> — Ingen alarmer fundet.</p>" if query else ""

    return render_template_string('''
<!DOCTYPE html>
<html lang="da">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AgriTech | Søgning</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #eef2f6; margin: 0; }
        header { background: #1B365D; color: white; padding: 16px 32px; display: flex; justify-content: space-between; align-items: center; }
        header h2 { margin: 0; font-size: 20px; }
        nav a { color: #d0e1f9; text-decoration: none; margin-left: 20px; font-size: 14px; }
        .container { max-width: 900px; margin: 30px auto; padding: 25px; background: white; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.05); }
        .search-box { display: flex; gap: 10px; margin-bottom: 20px; }
        input { flex: 1; padding: 11px; border: 1px solid #ccd4de; border-radius: 6px; font-size: 14px; }
        button { background: #2e86de; color: white; border: none; padding: 11px 22px; border-radius: 6px; font-weight: 600; cursor: pointer; }
        .result-area { background: #f8fafc; padding: 15px; border-radius: 6px; border: 1px solid #e2e8f0; }
    </style>
</head>
<body>
    <header>
        <h2>AgriTech | Klimastyring</h2>
        <nav>
            <a href="/dashboard?id=1">Dashboard</a>
            <a href="/search">Søgning & Log</a>
            <a href="/logout">Log ud</a>
        </nav>
    </header>
    <div class="container">
        <h3>Søg i sensorlog og alarmer</h3>
        <form method="GET" action="/search" class="search-box">
            <input type="text" name="q" placeholder="Indtast sensor-ID eller søgeord..." value="">
            <button type="submit">Søg</button>
        </form>
        {% if result_html %}
        <div class="result-area">
            {{ result_html | safe }}
        </div>
        {% endif %}
    </div>
</body>
</html>
    ''', result_html=result_html)


# LOGOUT (/logout)
@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect(url_for('login')))
    resp.delete_cookie('farm_session')
    return resp


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)