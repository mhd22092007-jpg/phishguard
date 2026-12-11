"""PhishGuard website in Python (Flask).
Run:  pip install -r requirements.txt  &&  python app.py   -> http://127.0.0.1:5000
URLs are analyzed as text only; the site never opens a submitted URL."""
import json
from pathlib import Path
from flask import Flask, request, redirect, url_for, render_template_string
from phishguard import analyze_url

app = Flask(__name__)
HISTORY = Path(__file__).with_name("history.json")

def load():
    try: return json.loads(HISTORY.read_text(encoding="utf-8"))
    except Exception: return []

def save(items): HISTORY.write_text(json.dumps(items[:200], indent=2, ensure_ascii=False), encoding="utf-8")

BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }} — PhishGuard</title>
<style>
:root{--bg:#070b14;--panel:#0e1524;--line:#1e2a40;--txt:#e6edf7;--mut:#8b9bb4;--pri:#22d3ee;--low:#22c55e;--med:#f59e0b;--high:#ef4444}
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,sans-serif;background:var(--bg);color:var(--txt)}
a{color:var(--pri);text-decoration:none}.wrap{display:flex;min-height:100vh}
nav{width:220px;background:var(--panel);border-right:1px solid var(--line);padding:20px}
nav b{display:block;font-size:20px;margin-bottom:20px}nav a{display:block;padding:10px;border-radius:8px;color:var(--mut)}
nav a.on,nav a:hover{background:#13203a;color:var(--txt)}main{flex:1;padding:28px;max-width:1000px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin:16px 0}
input,select{background:#0a101c;border:1px solid var(--line);color:var(--txt);padding:12px;border-radius:10px;font-family:monospace}
input[name=url]{width:100%}button{background:var(--pri);color:#04121a;border:0;padding:12px 20px;border-radius:10px;font-weight:700;cursor:pointer}
.row{display:flex;gap:10px;flex-wrap:wrap}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.LOW{color:var(--low)}.MEDIUM{color:var(--med)}.HIGH{color:var(--high)}.mut{color:var(--mut)}
.bar{height:10px;background:#1a2438;border-radius:9px;overflow:hidden}.bar i{display:block;height:100%}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid var(--line);text-align:left;font-size:14px}
.err{border-color:var(--high);background:#2a0f14}footer{color:var(--mut);font-size:13px;margin-top:30px}
@media(max-width:700px){.wrap{flex-direction:column}nav{width:auto;display:flex;gap:4px;flex-wrap:wrap}nav b{width:100%}}
</style></head><body><div class="wrap"><nav><b>🛡️ PhishGuard</b>
{% for p,n in [('overview','Overview'),('scanner','URL Scanner'),('qr_scanner','QR Scanner'),('history','Scan History'),('guide','Security Guide')] %}
<a href="{{ url_for(p) }}" class="{{ 'on' if page==p }}">{{ n }}</a>{% endfor %}</nav>
<main>{{ body|safe }}<footer>PhishGuard · Educational Demo — results are indicators, not guarantees. URLs are never opened.</footer></main></div></body></html>"""

def page(name, title, tpl, **ctx):
    body = render_template_string(tpl, **ctx)
    return render_template_string(BASE, page=name, title=title, body=body)

COLOR = {"LOW": "var(--low)", "MEDIUM": "var(--med)", "HIGH": "var(--high)"}
ADVICE = {"LOW": "Still double-check the address before signing in.",
          "MEDIUM": "Verify the site through an official source before entering any data.",
          "HIGH": "Do not enter passwords or payment details. Reach the service via its official app or typed address."}

RESULT = """<div class="panel"><div class="row" style="justify-content:space-between">
<div><div class="mut">Analyzed URL</div><code>{{ r.normalizedUrl }}</code></div>
<div style="text-align:right"><div style="font-size:42px;font-weight:800" class="{{ r.level }}">{{ r.score }}</div>
<div class="{{ r.level }}"><b>{{ r.level }} RISK</b></div></div></div>
<div class="bar" style="margin:14px 0"><i style="width:{{ r.score }}%;background:{{ color[r.level] }}"></i></div>
<p>{{ r.summary }}</p><p class="mut">{{ advice[r.level] }}</p></div>
<div class="panel"><h3>Findings</h3>{% for i in r.indicators %}
<details style="margin:8px 0"><summary><b>+{{ i.points }}</b> {{ i.label }}</summary><p class="mut">{{ i.detail }}</p></details>
{% else %}<p class="mut">No suspicious indicators found.</p>{% endfor %}
{% if r.positives %}<h3>Positive signs</h3><ul>{% for p in r.positives %}<li class="LOW">{{ p }}</li>{% endfor %}</ul>{% endif %}</div>
<div class="panel"><h3>URL details</h3><div class="grid">{% for k,v in r.details.items() %}
<div><div class="mut">{{ k }}</div><code>{{ v }}</code></div>{% endfor %}</div></div>"""

@app.route("/")
def index(): return redirect(url_for("overview"))

@app.route("/overview")
def overview():
    items = load(); c = {l: sum(1 for i in items if i["level"] == l) for l in ("LOW", "MEDIUM", "HIGH")}
    return page("overview", "Overview", """<h1>Spot phishing links before you click</h1>
<p class="mut">Analyze any URL for suspicious patterns — locally, without visiting it.</p><a href="{{ url_for('scanner') }}"><button>Scan a URL</button></a>
<div class="grid" style="margin-top:20px">
<div class="panel"><div class="mut">Total scans</div><h2>{{ total }}</h2></div>
{% for l in ['LOW','MEDIUM','HIGH'] %}<div class="panel"><div class="mut">{{ l }} risk</div><h2 class="{{ l }}">{{ c[l] }}</h2></div>{% endfor %}</div>
<div class="panel"><h3>Recent scans</h3>{% for r in items[:5] %}<p><span class="{{ r.level }}">{{ r.level }}</span> · {{ r.score }} · <code>{{ r.normalizedUrl }}</code></p>
{% else %}<p class="mut">No scan data yet.</p>{% endfor %}</div>""", items=items, total=len(items), c=c)

EXAMPLES = ["https://www.wikipedia.org", "http://secure-login.account-verify.example.net/update", "http://192.168.1.10/login"]

@app.route("/scanner", methods=["GET", "POST"])
def scanner():
    value, error, r = "", None, None
    if request.method == "POST":
        value = request.form.get("url", "").strip()
        if not value: error = "URL required — enter a URL before starting the analysis."
        else:
            r = analyze_url(value)
            if r: save([r] + load())
            else: error = "Invalid URL — enter a valid URL such as https://example.com"
    elif request.args.get("id"):
        r = next((i for i in load() if i["createdAt"] == request.args["id"]), None)
    return page("scanner", "URL Scanner", """<h1>URL Security Scanner</h1>
<div class="panel"><form method="post"><div class="row"><input name="url" value="{{ value }}" placeholder="https://example.com/login" style="flex:1">
<button>Analyze URL</button></div></form>{% if error %}<div class="panel err">{{ error }}</div>{% endif %}
<p class="mut">Try: {% for e in examples %}<form method="post" style="display:inline"><input type="hidden" name="url" value="{{ e }}">
<button style="background:none;color:var(--pri);padding:4px">{{ e }}</button></form>{% endfor %}</p>
<p class="mut">🛡️ Your URL is analyzed locally. PhishGuard does not open or visit the submitted website.</p></div>
{% if r %}""" + RESULT + "{% endif %}", value=value, error=error, r=r, examples=EXAMPLES, color=COLOR, advice=ADVICE)

@app.route("/qr-scanner", methods=["GET", "POST"])
def qr_scanner():
    value, error, r = "", None, None

    if request.method == "POST":
        value = request.form.get("url", "").strip()
        if not value:
            error = "No URL was detected in the QR code."
        else:
            r = analyze_url(value)
            if r:
                save([r] + load())
            else:
                error = "Invalid URL detected."

    return page("qr-scanner", "QR Scanner", """
    <h1>QR Code Scanner</h1>
    <div class="panel">
        <p>Scan a QR code using your camera.</p>
       <div id="qr-reader" style="width:100%;max-width:450px"></div>
        <p id="qr-status" class="mut">Starting camera...</p>
        <form method="post">
            <input type="hidden" name="url" id="qr-url">
            <button type="submit">Analyze QR Link</button>
        </form>
        {% if error %}<p class="HIGH">{{ error }}</p>{% endif %}
    </div>
    {% if r %}""" + RESULT + """{% endif %}
    <script src="https://unpkg.com/html5-qrcode"></script>
    <script>
    const scanner = new Html5Qrcode("qr-reader");
const statusText = document.getElementById("qr-status");

scanner.start(
    { facingMode: "environment" },
    { fps: 10, qrbox: { width: 250, height: 250 } },
    function(decodedText) {
        document.getElementById("qr-url").value = decodedText;
        statusText.textContent = "QR detected. Analyzing...";
        scanner.stop().then(function() {
            document.querySelector('form[method="post"]').submit();
        });
    },
    function(errorMessage) {}
).catch(function(error) {
    statusText.textContent = "Camera could not start. Allow camera access.";
});
    </script>
    """, error=error, r=r, color=COLOR, advice=ADVICE)
@app.route("/history")
def history():
    q = request.args.get("q", "").lower(); lvl = request.args.get("level", "")
    items = [i for i in load() if q in i["normalizedUrl"].lower() and (not lvl or i["level"] == lvl)]
    return page("history", "Scan History", """<h1>Scan History</h1>
<form class="row"><input name="q" value="{{ q }}" placeholder="Search URLs"><select name="level"><option value="">All levels</option>
{% for l in ['LOW','MEDIUM','HIGH'] %}<option {{ 'selected' if l==lvl }}>{{ l }}</option>{% endfor %}</select><button>Filter</button></form>
<form method="post" action="{{ url_for('clear') }}" onsubmit="return confirm('Clear all history?')" style="margin-top:10px"><button style="background:var(--high);color:#fff">Clear all</button></form>
<div class="panel" style="overflow-x:auto"><table><tr><th>Date</th><th>URL</th><th>Score</th><th>Level</th><th></th></tr>
{% for r in items %}<tr><td>{{ r.createdAt[:16].replace('T',' ') }}</td><td><code>{{ r.normalizedUrl }}</code></td><td>{{ r.score }}</td>
<td class="{{ r.level }}">{{ r.level }}</td><td><a href="{{ url_for('scanner', id=r.createdAt) }}">View</a> ·
<form method="post" action="{{ url_for('delete') }}" style="display:inline"><input type="hidden" name="id" value="{{ r.createdAt }}"><button style="background:none;color:var(--high);padding:0">Delete</button></form></td></tr>
{% else %}<tr><td colspan="5" class="mut">No scans found.</td></tr>{% endfor %}</table></div>""", items=items, q=q, lvl=lvl)

@app.post("/history/delete")
def delete():
    save([i for i in load() if i["createdAt"] != request.form.get("id")]); return redirect(url_for("history"))

@app.post("/history/clear")
def clear(): save([]); return redirect(url_for("history"))

SIGNS = [("Insecure HTTP", "http://bank-example.com", "Data is sent unencrypted."),
         ("IP address instead of domain", "http://192.168.1.10/login", "Real services use domain names."),
         ("Very long URL", "https://example.com/a/b/c?x=...", "Length can hide the real destination."),
         ("Many subdomains", "paypal.com.secure.verify.evil.net", "The real domain is at the end."),
         ("Bait keywords", "verify-account-login.net", "Urgency words are common in phishing."),
         ("Look-alike characters", "xn--pypal-4ve.com", "Punycode can imitate brands."),
         ("'@' in URL", "https://bank.com@evil.net", "Everything before @ is ignored by the browser.")]

@app.route("/guide")
def guide():
    return page("guide", "Security Guide", """<h1>Security Guide</h1><div class="grid">{% for t,e,w in signs %}
<div class="panel"><h3>⚠️ {{ t }}</h3><code class="mut">{{ e }}</code><p>{{ w }}</p></div>{% endfor %}</div>
<div class="panel"><h3>Before You Click</h3><ul><li>Check the real domain at the end of the hostname.</li><li>Don't trust a link just because it uses HTTPS.</li>
<li>Type important addresses yourself.</li><li>Never enter passwords from a link in an unexpected message.</li></ul></div>""", signs=SIGNS)

if __name__ == "__main__":
    app.run(debug=True)
