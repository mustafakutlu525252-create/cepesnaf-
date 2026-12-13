# -*- coding: utf-8 -*-
"""
CEPESNAF INFINITY V8.0
Android Pydroid 3 uyumlu tek dosyalı işletme yönetim sistemi.
Kurulum: pip install flask
Çalıştırma: python CEPESNAF_INFINITY_V8.py
Tarayıcı: http://127.0.0.1:5000 (aynı Wi-Fi: http://TELEFON_IP:5000)
İlk açılışta yönetici hesabı oluşturulur.
"""
import os, sqlite3, secrets, hashlib, hmac, csv, io, json, shutil, time, socket
from datetime import datetime, date, timedelta
from functools import wraps
from flask import Flask, request, redirect, url_for, session, render_template_string, flash, send_file, abort, Response

ROOT = os.path.dirname(os.path.abspath(__file__))
# Hosting ortamında kalıcı disk; Pydroid'de dosyanın bulunduğu klasör kullanılır.
DATA_DIR = os.environ.get("CEPESNAF_DATA_DIR", ROOT)
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "cepesnaf_infinity_v8.db")
BACKUP_DIR = os.path.join(DATA_DIR, "cepesnaf_backups")
CONFIG_PATH = os.path.join(DATA_DIR, "cepesnaf_config.json")
os.makedirs(BACKUP_DIR, exist_ok=True)

def load_config():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    cfg = {"secret_key": secrets.token_hex(32)}
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    return cfg

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or load_config()["secret_key"]
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("COOKIE_SECURE", "0") == "1"),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
)

def db():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    return con

def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
      salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'staff', active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS products(
      id INTEGER PRIMARY KEY, barcode TEXT UNIQUE, name TEXT NOT NULL, category TEXT DEFAULT '',
      unit TEXT DEFAULT 'Adet', buy_price REAL NOT NULL DEFAULT 0, sell_price REAL NOT NULL DEFAULT 0,
      stock REAL NOT NULL DEFAULT 0, min_stock REAL NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS customers(
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT DEFAULT '', email TEXT DEFAULT '',
      address TEXT DEFAULT '', notes TEXT DEFAULT '', balance REAL NOT NULL DEFAULT 0,
      points INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS suppliers(
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT DEFAULT '', email TEXT DEFAULT '',
      notes TEXT DEFAULT '', created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sales(
      id INTEGER PRIMARY KEY, receipt_no TEXT UNIQUE NOT NULL, customer_id INTEGER,
      subtotal REAL NOT NULL, discount REAL NOT NULL DEFAULT 0, total REAL NOT NULL,
      paid REAL NOT NULL, debt REAL NOT NULL, payment_method TEXT NOT NULL,
      created_by INTEGER, created_at TEXT NOT NULL,
      FOREIGN KEY(customer_id) REFERENCES customers(id), FOREIGN KEY(created_by) REFERENCES users(id));
    CREATE TABLE IF NOT EXISTS sale_items(
      id INTEGER PRIMARY KEY, sale_id INTEGER NOT NULL, product_id INTEGER,
      product_name TEXT NOT NULL, qty REAL NOT NULL, unit_price REAL NOT NULL,
      unit_cost REAL NOT NULL, line_total REAL NOT NULL,
      FOREIGN KEY(sale_id) REFERENCES sales(id), FOREIGN KEY(product_id) REFERENCES products(id));
    CREATE TABLE IF NOT EXISTS expenses(
      id INTEGER PRIMARY KEY, title TEXT NOT NULL, category TEXT DEFAULT '',
      amount REAL NOT NULL, note TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS cash_moves(
      id INTEGER PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, amount REAL NOT NULL,
      ref_type TEXT DEFAULT '', ref_id INTEGER, created_by INTEGER, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS payments(
      id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, amount REAL NOT NULL,
      method TEXT DEFAULT 'Nakit', note TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL,
      FOREIGN KEY(customer_id) REFERENCES customers(id));
    CREATE TABLE IF NOT EXISTS returns(
      id INTEGER PRIMARY KEY, sale_id INTEGER NOT NULL, amount REAL NOT NULL,
      reason TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL,
      FOREIGN KEY(sale_id) REFERENCES sales(id));
    CREATE TABLE IF NOT EXISTS return_items(
      id INTEGER PRIMARY KEY, return_id INTEGER NOT NULL, sale_item_id INTEGER NOT NULL,
      qty REAL NOT NULL, amount REAL NOT NULL,
      FOREIGN KEY(return_id) REFERENCES returns(id), FOREIGN KEY(sale_item_id) REFERENCES sale_items(id));
    CREATE TABLE IF NOT EXISTS stock_moves(
      id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL, kind TEXT NOT NULL,
      qty REAL NOT NULL, note TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL,
      FOREIGN KEY(product_id) REFERENCES products(id));
    CREATE TABLE IF NOT EXISTS audit_logs(
      id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL, detail TEXT DEFAULT '',
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS purchase_orders(
      id INTEGER PRIMARY KEY, supplier_id INTEGER, status TEXT DEFAULT 'Taslak',
      total REAL DEFAULT 0, note TEXT DEFAULT '', created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS purchase_items(
      id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL, product_id INTEGER NOT NULL,
      qty REAL NOT NULL, unit_cost REAL NOT NULL,
      FOREIGN KEY(order_id) REFERENCES purchase_orders(id),
      FOREIGN KEY(product_id) REFERENCES products(id));
    """)
    con.commit()
    con.close()

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def money(v):
    return f"{float(v or 0):,.2f} ₺".replace(",", "X").replace(".", ",").replace("X", ".")

def num(value, default=0):
    try:
        return float(str(value).replace(",", "."))
    except Exception:
        return default

def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
    return salt, digest

def verify_password(password, salt, expected):
    return hmac.compare_digest(hash_password(password, salt)[1], expected)

def log(action, detail=""):
    con = db()
    con.execute("INSERT INTO audit_logs(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                (session.get("uid"), action, str(detail)[:500], now()))
    con.commit()
    con.close()

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]

@app.context_processor
def inject():
    return {"csrf": csrf_token, "money": money, "user": session.get("username"),
            "role": session.get("role"), "year": datetime.now().year}

@app.before_request
def protect_post():
    if request.method == "POST":
        token = request.form.get("_csrf", "")
        if not token or not hmac.compare_digest(token, session.get("_csrf", "")):
            abort(400, "Güvenlik doğrulaması başarısız. Sayfayı yenileyin.")

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

def page(title, body, **kwargs):
    return render_template_string(BASE, title=title, body=render_template_string(body, **kwargs))

BASE = r"""
<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{title}} · CEPESNAF INFINITY</title>
<style>
:root{--bg:#0a1020;--panel:#121c31;--panel2:#182640;--line:#263653;--txt:#edf3ff;--muted:#91a2bf;--a:#58a6ff;--green:#27c995;--red:#ff647c;--gold:#f5c45e}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(145deg,#0a1020,#101a2d);color:var(--txt);font:14px system-ui,Arial}
a{color:var(--a);text-decoration:none}.shell{display:flex;min-height:100vh}.side{width:245px;background:#0b1426;border-right:1px solid var(--line);padding:20px 14px;flex-shrink:0}
.brand{font-size:19px;font-weight:900;letter-spacing:.5px;padding:8px 10px 20px}.brand span{color:var(--a)}.nav a{display:block;color:#b7c5dc;padding:11px 12px;border-radius:10px;margin:3px 0}.nav a:hover{background:#192943;color:white}
main{flex:1;min-width:0;padding:22px;max-width:1600px;margin:auto;width:100%}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:22px}.top h1{font-size:23px;margin:0}.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px}.card{background:linear-gradient(145deg,var(--panel),#111b2d);border:1px solid var(--line);border-radius:15px;padding:16px;margin-bottom:14px;min-width:0}.metric{font-size:25px;font-weight:800;margin-top:8px}.metric-label{color:var(--muted);font-size:12px}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.between{display:flex;justify-content:space-between;align-items:center;gap:12px}
input,select,textarea{background:#0b1527;color:var(--txt);border:1px solid #314461;border-radius:9px;padding:11px;width:100%;font:inherit}
label{display:block;color:#b7c5dc;margin:9px 0 5px}button,.btn{border:0;background:var(--a);color:#061326;padding:10px 14px;border-radius:9px;font-weight:750;cursor:pointer;display:inline-block}
.btn.secondary,button.secondary{background:#263957;color:#eaf2ff}.btn.danger,button.danger{background:#612b3a;color:#ffe5ea}.btn.good{background:#145b4b;color:#d9fff3}
form.inline{display:inline}.formgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;min-width:620px}th,td{text-align:left;padding:11px 9px;border-bottom:1px solid var(--line)}th{color:#9fb2d0;font-size:12px}td{font-size:13px}.pill{background:#243653;color:#c9dcfa;padding:4px 8px;border-radius:20px;font-size:11px}.goodtxt{color:var(--green)}.badtxt{color:var(--red)}.alert{padding:11px 14px;background:#263957;border-radius:10px;margin-bottom:12px}.flash{padding:10px 13px;background:#193b35;border:1px solid #27695a;border-radius:9px;margin-bottom:9px}.actions{display:flex;gap:6px;flex-wrap:wrap}.small{font-size:12px}.bar{height:9px;background:#263653;border-radius:9px;overflow:hidden}.bar i{display:block;height:100%;background:linear-gradient(90deg,#438cff,#27c995)}
@media(max-width:900px){.side{width:190px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){.shell{display:block}.side{width:100%;padding:10px;border-right:0;border-bottom:1px solid var(--line)}.brand{padding:5px 8px 10px}.nav{display:flex;overflow:auto;gap:4px}.nav a{white-space:nowrap;padding:9px}.nav a:nth-child(n){display:block}main{padding:13px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{font-size:20px}.formgrid{grid-template-columns:1fr}.top h1{font-size:19px}}
</style></head><body>
{% if user %}<div class="shell"><aside class="side"><div class="brand">CEPESNAF <span>∞</span><div class="muted small">INFINITY V8.0</div></div><nav class="nav">
<a href="/">▦ Genel Bakış</a><a href="/pos">＋ Hızlı Satış</a><a href="/sales">▤ Satış Geçmişi</a><a href="/products">▣ Ürün & Stok</a><a href="/customers">♙ Müşteriler</a><a href="/suppliers">♧ Tedarikçiler</a><a href="/purchases">⇧ Mal Kabul</a><a href="/expenses">− Giderler</a><a href="/cash">₺ Kasa</a><a href="/reports">▥ Raporlar</a>{% if role=='admin' %}<a href="/users">⚙ Personel</a><a href="/audit">◷ İşlem Kayıtları</a>{% endif %}<a href="/backup">⬇ Yedekleme</a><a href="/logout">⇥ Çıkış</a>
</nav></aside><main><div class="top"><h1>{{title}}</h1><div class="muted small">{{user}} · {{role}}</div></div>
{% with msgs=get_flashed_messages() %}{% for m in msgs %}<div class="flash">{{m}}</div>{% endfor %}{% endwith %}{{body|safe}}<div class="muted small" style="text-align:center;padding:20px">CEPESNAF INFINITY V8.0 · Yerel işletme yönetimi · {{year}}</div></main></div>
{% else %}<main style="max-width:520px;padding-top:8vh"><div class="card"><div class="brand">CEPESNAF <span>∞</span></div><h2>{{title}}</h2>{% with msgs=get_flashed_messages() %}{% for m in msgs %}<div class="flash">{{m}}</div>{% endfor %}{% endwith %}{{body|safe}}</div></main>{% endif %}
</body></html>
"""

AUTH = r"""
<form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}">
{% if setup %}<label>Yönetici kullanıcı adı</label><input name="username" required minlength="3">
<label>Şifre (en az 8 karakter)</label><input name="password" type="password" required minlength="8">
<label>Şifre tekrar</label><input name="confirm" type="password" required minlength="8"><button style="width:100%;margin-top:15px">Yönetici hesabını oluştur</button>
{% else %}<label>Kullanıcı adı</label><input name="username" required>
<label>Şifre</label><input name="password" type="password" required><button style="width:100%;margin-top:15px">Giriş yap</button>{% endif %}</form>
"""

@app.route("/setup", methods=["GET","POST"])
def setup():
    con=db(); count=con.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]; con.close()
    if count: return redirect(url_for("login"))
    if request.method=="POST":
        u=request.form.get("username","").strip(); p=request.form.get("password","")
        if len(u)<3 or len(p)<8 or p!=request.form.get("confirm"): flash("Bilgileri kontrol edin; şifreler aynı ve en az 8 karakter olmalı.")
        else:
            salt,digest=hash_password(p); con=db()
            con.execute("INSERT INTO users(username,password_hash,salt,role,created_at) VALUES(?,?,?,'admin',?)",(u,digest,salt,now())); con.commit(); con.close()
            flash("Yönetici oluşturuldu. Giriş yapabilirsiniz."); return redirect(url_for("login"))
    return page("İlk Kurulum",AUTH,setup=True)

@app.route("/login",methods=["GET","POST"])
def login():
    con=db(); count=con.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]; con.close()
    if not count:return redirect(url_for("setup"))
    if request.method=="POST":
        con=db(); row=con.execute("SELECT * FROM users WHERE username=? AND active=1",(request.form.get("username","").strip(),)).fetchone(); con.close()
        if row and verify_password(request.form.get("password",""),row["salt"],row["password_hash"]):
            session.clear(); session["uid"]=row["id"]; session["username"]=row["username"]; session["role"]=row["role"]; log("Giriş","Başarılı")
            return redirect(url_for("dashboard"))
        flash("Kullanıcı adı veya şifre hatalı.")
    return page("Güvenli Giriş",AUTH,setup=False)

@app.route("/logout")
@login_required
def logout():
    log("Çıkış"); session.clear(); return redirect(url_for("login"))

@app.route("/")
@login_required
def dashboard():
    con=db(); today=date.today().isoformat()
    sales=con.execute("SELECT COALESCE(SUM(total),0) v,COALESCE(SUM(paid),0) p,COUNT(*) n FROM sales WHERE date(created_at)=?",(today,)).fetchone()
    expenses=con.execute("SELECT COALESCE(SUM(amount),0) v FROM expenses WHERE date(created_at)=?",(today,)).fetchone()["v"]
    debt=con.execute("SELECT COALESCE(SUM(balance),0) v FROM customers").fetchone()["v"]
    stock=con.execute("SELECT COUNT(*) n FROM products WHERE archived=0").fetchone()["n"]
    critical=con.execute("SELECT COUNT(*) n FROM products WHERE archived=0 AND stock<=min_stock").fetchone()["n"]
    profit=con.execute("SELECT COALESCE(SUM((si.unit_price-si.unit_cost)*si.qty),0) v FROM sale_items si JOIN sales s ON s.id=si.sale_id WHERE date(s.created_at)=?",(today,)).fetchone()["v"]
    recent=con.execute("SELECT id,receipt_no,total,created_at FROM sales ORDER BY id DESC LIMIT 7").fetchall()
    low=con.execute("SELECT name,stock,min_stock,unit FROM products WHERE archived=0 AND stock<=min_stock ORDER BY stock LIMIT 6").fetchall()
    con.close()
    body=r"""
    <div class="grid">
    <div class="card"><div class="metric-label">Bugünkü satış</div><div class="metric">{{money(s.total)}}</div><div class="muted small">{{s.n}} işlem</div></div>
    <div class="card"><div class="metric-label">Bugünkü tahsilat</div><div class="metric goodtxt">{{money(s.p)}}</div></div>
    <div class="card"><div class="metric-label">Bugünkü gider</div><div class="metric badtxt">{{money(expenses)}}</div></div>
    <div class="card"><div class="metric-label">Tahmini ürün brüt kârı</div><div class="metric">{{money(profit)}}</div></div>
    <div class="card"><div class="metric-label">Toplam müşteri bakiyesi</div><div class="metric">{{money(debt)}}</div></div>
    <div class="card"><div class="metric-label">Aktif ürün</div><div class="metric">{{stock}}</div></div>
    <div class="card"><div class="metric-label">Kritik stok</div><div class="metric badtxt">{{critical}}</div></div>
    <div class="card"><div class="metric-label">Bugünkü satış - gider</div><div class="metric">{{money(s.total-expenses)}}</div><div class="muted small">Ürün maliyetini içermez</div></div></div>
    <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(280px,1fr));margin-top:8px">
    <div class="card"><div class="between"><b>Son satışlar</b><a href="/sales">Tümü →</a></div><div class="tablewrap"><table><tr><th>Fiş</th><th>Tutar</th><th>Tarih</th></tr>{% for r in recent %}<tr><td><a href="/sale/{{r.id}}">{{r.receipt_no}}</a></td><td>{{money(r.total)}}</td><td>{{r.created_at[5:16]}}</td></tr>{% else %}<tr><td colspan="3">Henüz satış yok.</td></tr>{% endfor %}</table></div></div>
    <div class="card"><div class="between"><b>Stok uyarıları</b><a href="/products">Stoklara git →</a></div>{% for p in low %}<div class="between" style="padding:10px 0;border-bottom:1px solid #263653"><span>{{p.name}}</span><span class="badtxt">{{p.stock}} {{p.unit}}</span></div>{% else %}<p class="goodtxt">Kritik stok bulunmuyor.</p>{% endfor %}</div></div>
    """
    return page("Genel Bakış",body,s=sales,expenses=expenses,debt=debt,stock=stock,critical=critical,profit=profit,recent=recent,low=low)

@app.route("/products",methods=["GET","POST"])
@login_required
def products():
    con=db()
    if request.method=="POST":
        name=request.form.get("name","").strip(); barcode=request.form.get("barcode","").strip() or None
        if not name: flash("Ürün adı zorunludur.")
        else:
            try:
                cur=con.execute("INSERT INTO products(barcode,name,category,unit,buy_price,sell_price,stock,min_stock,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (barcode,name,request.form.get("category",""),request.form.get("unit","Adet"),num(request.form.get("buy")),num(request.form.get("sell")),num(request.form.get("stock")),num(request.form.get("min_stock")),now()))
                pid=cur.lastrowid
                if num(request.form.get("stock")): con.execute("INSERT INTO stock_moves(product_id,kind,qty,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(pid,"İlk stok",num(request.form.get("stock")),"Ürün oluşturuldu",session["uid"],now()))
                con.commit(); flash("Ürün kaydedildi."); log("Ürün eklendi",name)
            except sqlite3.IntegrityError: flash("Bu barkod başka bir üründe kayıtlı.")
    q=request.args.get("q","").strip()
    rows=con.execute("SELECT * FROM products WHERE archived=0 AND (name LIKE ? OR COALESCE(barcode,'') LIKE ?) ORDER BY name",(f"%{q}%",f"%{q}%")).fetchall(); con.close()
    body=r"""
    <div class="card"><b>Yeni ürün ekle</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid">
    <div><label>Ürün adı *</label><input name="name" required></div><div><label>Barkod</label><input name="barcode"></div>
    <div><label>Kategori</label><input name="category"></div><div><label>Birim</label><select name="unit"><option>Adet</option><option>Kg</option><option>Lt</option><option>Paket</option><option>Koli</option><option>Metre</option></select></div>
    <div><label>Alış fiyatı</label><input name="buy" type="number" step="0.01" min="0" value="0"></div><div><label>Satış fiyatı</label><input name="sell" type="number" step="0.01" min="0" value="0"></div>
    <div><label>Mevcut stok</label><input name="stock" type="number" step="0.001" value="0"></div><div><label>Minimum stok</label><input name="min_stock" type="number" step="0.001" value="0"></div></div><button style="margin-top:12px">Ürünü kaydet</button></form></div>
    <div class="card"><form class="row"><input name="q" placeholder="Ürün veya barkod ara..." value="{{q}}" style="max-width:360px"><button>Ara</button><a class="btn secondary" href="/products">Temizle</a></form><div class="tablewrap"><table><tr><th>Ürün</th><th>Barkod</th><th>Alış</th><th>Satış</th><th>Stok</th><th>İşlem</th></tr>{% for p in rows %}<tr><td><b>{{p.name}}</b><div class="muted small">{{p.category}}</div></td><td>{{p.barcode or '-'}}</td><td>{{money(p.buy_price)}}</td><td>{{money(p.sell_price)}}</td><td class="{{'badtxt' if p.stock<=p.min_stock else 'goodtxt'}}">{{p.stock}} {{p.unit}}</td><td><div class="actions"><a class="btn secondary" href="/product/{{p.id}}">Düzenle</a><form class="inline" method="post" action="/product/{{p.id}}/archive"><input type="hidden" name="_csrf" value="{{csrf()}}"><button class="danger" onclick="return confirm('Ürün arşivlensin mi?')">Arşivle</button></form></div></td></tr>{% else %}<tr><td colspan="6">Ürün bulunamadı.</td></tr>{% endfor %}</table></div></div>
    """
    return page("Ürün & Stok Yönetimi",body,rows=rows,q=q)

@app.route("/product/<int:pid>",methods=["GET","POST"])
@login_required
def product_edit(pid):
    con=db(); p=con.execute("SELECT * FROM products WHERE id=?",(pid,)).fetchone()
    if not p: con.close(); abort(404)
    if request.method=="POST":
        con.execute("UPDATE products SET name=?,barcode=?,category=?,unit=?,buy_price=?,sell_price=?,min_stock=? WHERE id=?",
        (request.form.get("name","").strip(),request.form.get("barcode","").strip() or None,request.form.get("category",""),request.form.get("unit","Adet"),num(request.form.get("buy")),num(request.form.get("sell")),num(request.form.get("min_stock")),pid))
        con.commit(); con.close(); flash("Ürün güncellendi."); log("Ürün düzenlendi",str(pid)); return redirect(url_for("products"))
    con.close()
    body=r"""<div class="card"><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid">
    <div><label>Ürün adı</label><input name="name" value="{{p.name}}" required></div><div><label>Barkod</label><input name="barcode" value="{{p.barcode or ''}}"></div>
    <div><label>Kategori</label><input name="category" value="{{p.category}}"></div><div><label>Birim</label><input name="unit" value="{{p.unit}}"></div>
    <div><label>Alış fiyatı</label><input name="buy" type="number" step=".01" value="{{p.buy_price}}"></div><div><label>Satış fiyatı</label><input name="sell" type="number" step=".01" value="{{p.sell_price}}"></div>
    <div><label>Minimum stok</label><input name="min_stock" type="number" step=".001" value="{{p.min_stock}}"></div><div><label>Mevcut stok</label><input value="{{p.stock}}" disabled></div></div><button>Değişiklikleri kaydet</button></form></div>
    <div class="card"><b>Stok hareketi ekle</b><form method="post" action="/stock/{{p.id}}"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Hareket türü</label><select name="kind"><option value="Giriş">Stok girişi</option><option value="Çıkış">Stok çıkışı</option></select></div><div><label>Miktar</label><input name="qty" type="number" step=".001" min=".001" required></div><div style="grid-column:1/-1"><label>Açıklama</label><input name="note"></div></div><button>Stok hareketini kaydet</button></form></div>"""
    return page("Ürün Düzenle",body,p=p)

@app.post("/product/<int:pid>/archive")
@login_required
def product_archive(pid):
    con=db(); con.execute("UPDATE products SET archived=1 WHERE id=?",(pid,)); con.commit(); con.close(); log("Ürün arşivlendi",str(pid)); flash("Ürün arşivlendi."); return redirect(url_for("products"))

@app.post("/stock/<int:pid>")
@login_required
def stock_move(pid):
    qty=num(request.form.get("qty"))
    if qty<=0: flash("Miktar sıfırdan büyük olmalı."); return redirect(url_for("product_edit",pid=pid))
    kind=request.form.get("kind"); con=db(); p=con.execute("SELECT * FROM products WHERE id=? AND archived=0",(pid,)).fetchone()
    if not p: con.close(); abort(404)
    delta=qty if kind=="Giriş" else -qty
    if p["stock"]+delta<0: con.close(); flash("Stok negatif olamaz."); return redirect(url_for("product_edit",pid=pid))
    con.execute("UPDATE products SET stock=stock+? WHERE id=?",(delta,pid))
    con.execute("INSERT INTO stock_moves(product_id,kind,qty,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(pid,kind,delta,request.form.get("note",""),session["uid"],now()))
    con.commit(); con.close(); log("Stok hareketi",f"{p['name']} {delta}"); flash("Stok güncellendi."); return redirect(url_for("product_edit",pid=pid))

@app.route("/customers",methods=["GET","POST"])
@login_required
def customers():
    con=db()
    if request.method=="POST":
        name=request.form.get("name","").strip()
        if name:
            con.execute("INSERT INTO customers(name,phone,email,address,notes,created_at) VALUES(?,?,?,?,?,?)",(name,request.form.get("phone",""),request.form.get("email",""),request.form.get("address",""),request.form.get("notes",""),now())); con.commit(); flash("Müşteri eklendi."); log("Müşteri eklendi",name)
    q=request.args.get("q",""); rows=con.execute("SELECT * FROM customers WHERE name LIKE ? OR phone LIKE ? ORDER BY name",(f"%{q}%",f"%{q}%")).fetchall(); con.close()
    body=r"""<div class="card"><b>Yeni müşteri</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Ad soyad / Firma</label><input name="name" required></div><div><label>Telefon</label><input name="phone"></div><div><label>E-posta</label><input name="email"></div><div><label>Adres</label><input name="address"></div></div><label>Not</label><input name="notes"><button style="margin-top:10px">Müşteri ekle</button></form></div>
    <div class="card"><form class="row"><input name="q" value="{{q}}" placeholder="Müşteri ara..." style="max-width:320px"><button>Ara</button></form><div class="tablewrap"><table><tr><th>Müşteri</th><th>Telefon</th><th>Bakiye</th><th>Puan</th><th></th></tr>{% for c in rows %}<tr><td>{{c.name}}</td><td>{{c.phone}}</td><td class="{{'badtxt' if c.balance>0 else 'goodtxt'}}">{{money(c.balance)}}</td><td>{{c.points}}</td><td><a class="btn secondary" href="/customer/{{c.id}}">Hesap</a></td></tr>{% endfor %}</table></div></div>"""
    return page("Müşteri Yönetimi",body,rows=rows,q=q)

@app.route("/customer/<int:cid>",methods=["GET","POST"])
@login_required
def customer_detail(cid):
    con=db(); c=con.execute("SELECT * FROM customers WHERE id=?",(cid,)).fetchone()
    if not c: con.close(); abort(404)
    if request.method=="POST":
        amount=num(request.form.get("amount"))
        if amount<=0 or amount>c["balance"]: flash("Tahsilat tutarı müşteri bakiyesini aşamaz.")
        else:
            con.execute("UPDATE customers SET balance=balance-? WHERE id=?",(amount,cid))
            con.execute("INSERT INTO payments(customer_id,amount,method,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(cid,amount,request.form.get("method","Nakit"),request.form.get("note",""),session["uid"],now()))
            con.execute("INSERT INTO cash_moves(kind,title,amount,ref_type,ref_id,created_by,created_at) VALUES('Giriş',?,?, 'Tahsilat',?,?,?)",(f"{c['name']} tahsilat",amount,cid,session["uid"],now()))
            con.commit(); con.close(); log("Tahsilat",f"{c['name']} {amount}"); flash("Tahsilat kaydedildi."); return redirect(url_for("customer_detail",cid=cid))
    sales=con.execute("SELECT * FROM sales WHERE customer_id=? ORDER BY id DESC LIMIT 30",(cid,)).fetchall()
    pays=con.execute("SELECT * FROM payments WHERE customer_id=? ORDER BY id DESC LIMIT 30",(cid,)).fetchall(); con.close()
    body=r"""<div class="grid"><div class="card"><div class="metric-label">Müşteri bakiyesi</div><div class="metric">{{money(c.balance)}}</div></div><div class="card"><div class="metric-label">Sadakat puanı</div><div class="metric">{{c.points}}</div></div></div>
    <div class="card"><b>Tahsilat al</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Tutar</label><input name="amount" type="number" min=".01" step=".01" max="{{c.balance}}" required></div><div><label>Ödeme yöntemi</label><select name="method"><option>Nakit</option><option>Kart</option><option>Havale</option></select></div></div><label>Not</label><input name="note"><button style="margin-top:10px">Tahsilatı kaydet</button></form></div>
    <div class="card"><b>Satış geçmişi</b><div class="tablewrap"><table><tr><th>Fiş</th><th>Tutar</th><th>Kalan</th><th>Tarih</th></tr>{% for s in sales %}<tr><td><a href="/sale/{{s.id}}">{{s.receipt_no}}</a></td><td>{{money(s.total)}}</td><td>{{money(s.debt)}}</td><td>{{s.created_at}}</td></tr>{% else %}<tr><td colspan="4">Kayıt yok.</td></tr>{% endfor %}</table></div></div>
    <div class="card"><b>Tahsilat geçmişi</b><div class="tablewrap"><table><tr><th>Tarih</th><th>Tutar</th><th>Yöntem</th><th>Not</th></tr>{% for p in pays %}<tr><td>{{p.created_at}}</td><td>{{money(p.amount)}}</td><td>{{p.method}}</td><td>{{p.note}}</td></tr>{% endfor %}</table></div></div>"""
    return page(c["name"],body,c=c,sales=sales,pays=pays)

@app.route("/pos",methods=["GET","POST"])
@login_required
def pos():
    con=db()
    products=con.execute("SELECT id,name,barcode,sell_price,buy_price,stock,unit FROM products WHERE archived=0 AND stock>0 ORDER BY name").fetchall()
    customers=con.execute("SELECT id,name,balance FROM customers ORDER BY name").fetchall()
    if request.method=="POST":
        ids=request.form.getlist("product_id"); qtys=request.form.getlist("qty")
        cart=[]; subtotal=0; valid=True
        for pid,qv in zip(ids,qtys):
            q=num(qv); p=con.execute("SELECT * FROM products WHERE id=? AND archived=0",(pid,)).fetchone()
            if not p or q<=0 or q>p["stock"]: valid=False; break
            line=q*p["sell_price"]; subtotal+=line; cart.append((p,q,line))
        discount=num(request.form.get("discount")); paid=num(request.form.get("paid")); customer_id=request.form.get("customer_id") or None
        total=max(0,subtotal-discount)
        if not cart or not valid or discount<0 or discount>subtotal or paid<0 or paid>total:
            con.close(); flash("Sepet, stok, indirim veya ödeme tutarını kontrol edin."); return redirect(url_for("pos"))
        if total-paid>0 and not customer_id:
            con.close(); flash("Veresiye için müşteri seçmelisiniz."); return redirect(url_for("pos"))
        if customer_id and not con.execute("SELECT id FROM customers WHERE id=?",(customer_id,)).fetchone():
            con.close(); flash("Müşteri bulunamadı."); return redirect(url_for("pos"))
        try:
            con.execute("BEGIN IMMEDIATE")
            receipt="CF-"+datetime.now().strftime("%y%m%d%H%M%S")+"-"+secrets.token_hex(2).upper()
            cur=con.execute("INSERT INTO sales(receipt_no,customer_id,subtotal,discount,total,paid,debt,payment_method,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (receipt,customer_id,subtotal,discount,total,paid,total-paid,request.form.get("method","Nakit"),session["uid"],now()))
            sid=cur.lastrowid
            for p,q,line in cart:
                con.execute("INSERT INTO sale_items(sale_id,product_id,product_name,qty,unit_price,unit_cost,line_total) VALUES(?,?,?,?,?,?,?)",(sid,p["id"],p["name"],q,p["sell_price"],p["buy_price"],line))
                con.execute("UPDATE products SET stock=stock-? WHERE id=?",(q,p["id"]))
                con.execute("INSERT INTO stock_moves(product_id,kind,qty,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(p["id"],"Satış",-q,receipt,session["uid"],now()))
            if customer_id and total-paid>0: con.execute("UPDATE customers SET balance=balance+? WHERE id=?",(total-paid,customer_id))
            if customer_id: con.execute("UPDATE customers SET points=points+? WHERE id=?",(int(total//10),customer_id))
            if paid>0: con.execute("INSERT INTO cash_moves(kind,title,amount,ref_type,ref_id,created_by,created_at) VALUES('Giriş',? ,?,'Satış',?,?,?)",(receipt,paid,sid,session["uid"],now()))
            con.commit(); con.close(); log("Satış tamamlandı",receipt); flash("Satış tamamlandı: "+receipt); return redirect(url_for("sale_detail",sid=sid))
        except Exception:
            con.rollback(); con.close(); raise
    con.close()
    body=r"""<div class="card"><b>Satış sepeti</b><form method="post" id="posform"><input type="hidden" name="_csrf" value="{{csrf()}}">
    <div class="row"><div style="flex:2;min-width:220px"><label>Ürün seç</label><select id="prod"><option value="">Ürün seçin</option>{% for p in products %}<option value="{{p.id}}" data-price="{{p.sell_price}}" data-stock="{{p.stock}}">{{p.name}} · {{money(p.sell_price)}} · Stok {{p.stock}}</option>{% endfor %}</select></div><div style="align-self:end"><button type="button" onclick="addItem()">Sepete ekle</button></div></div>
    <div class="tablewrap"><table id="cart"><tr><th>Ürün</th><th>Stok</th><th>Fiyat</th><th>Miktar</th><th>Toplam</th><th></th></tr></table></div>
    <div class="formgrid"><div><label>Müşteri (veresiye için gerekli)</label><select name="customer_id"><option value="">Peşin / Müşterisiz</option>{% for c in customers %}<option value="{{c.id}}">{{c.name}} · Bakiye {{money(c.balance)}}</option>{% endfor %}</select></div>
    <div><label>Ödeme yöntemi</label><select name="method"><option>Nakit</option><option>Kart</option><option>Havale</option><option>Diğer</option></select></div>
    <div><label>İndirim (₺)</label><input id="discount" name="discount" type="number" step=".01" min="0" value="0" oninput="calc()"></div>
    <div><label>Alınan ödeme (₺)</label><input name="paid" type="number" step=".01" min="0" value="0" required></div></div>
    <div class="between" style="padding:15px 0"><b>Sepet toplamı</b><strong id="total" class="metric">0,00 ₺</strong></div><button>Satışı tamamla</button></form></div>
    <script>
    let count=0;function addItem(){let s=document.getElementById('prod'),o=s.options[s.selectedIndex];if(!o.value)return;let id=o.value;if(document.querySelector('[data-id="'+id+'"]')){alert('Ürün sepette zaten var. Miktarını artırın.');return}
    let tr=document.createElement('tr');tr.dataset.id=id;tr.innerHTML='<td>'+o.text.split(' · ')[0]+'<input type="hidden" name="product_id" value="'+id+'"></td><td>'+o.dataset.stock+'</td><td>'+o.dataset.price+'</td><td><input style="width:90px" type="number" name="qty" min=".001" max="'+o.dataset.stock+'" step=".001" value="1" oninput="calc()"></td><td class="line">'+o.dataset.price+'</td><td><button type="button" class="danger" onclick="this.closest(\\'tr\\').remove();calc()">×</button></td>';document.getElementById('cart').appendChild(tr);calc()}
    function calc(){let sum=0;document.querySelectorAll('#cart tr[data-id]').forEach(r=>{let q=Number(r.querySelector('[name=qty]').value)||0,p=Number(r.children[2].textContent)||0,v=q*p;sum+=v;r.querySelector('.line').textContent=v.toFixed(2)});sum=Math.max(0,sum-(Number(document.getElementById('discount').value)||0));document.getElementById('total').textContent=sum.toFixed(2)+' ₺'}
    </script>"""
    return page("Hızlı Satış",body,products=products,customers=customers)

@app.route("/sales")
@login_required
def sales():
    q=request.args.get("q",""); con=db(); rows=con.execute("SELECT s.*,c.name customer FROM sales s LEFT JOIN customers c ON c.id=s.customer_id WHERE s.receipt_no LIKE ? ORDER BY s.id DESC LIMIT 200",(f"%{q}%",)).fetchall(); con.close()
    body=r"""<div class="card"><form class="row"><input name="q" value="{{q}}" placeholder="Fiş numarası ara..." style="max-width:320px"><button>Ara</button></form><div class="tablewrap"><table><tr><th>Fiş</th><th>Müşteri</th><th>Toplam</th><th>Ödenen</th><th>Kalan</th><th>Tarih</th></tr>{% for s in rows %}<tr><td><a href="/sale/{{s.id}}">{{s.receipt_no}}</a></td><td>{{s.customer or '-'}}</td><td>{{money(s.total)}}</td><td>{{money(s.paid)}}</td><td>{{money(s.debt)}}</td><td>{{s.created_at}}</td></tr>{% else %}<tr><td colspan="6">Satış bulunamadı.</td></tr>{% endfor %}</table></div></div>"""
    return page("Satış Geçmişi",body,rows=rows,q=q)

@app.route("/sale/<int:sid>")
@login_required
def sale_detail(sid):
    con=db(); s=con.execute("SELECT s.*,c.name customer FROM sales s LEFT JOIN customers c ON c.id=s.customer_id WHERE s.id=?",(sid,)).fetchone()
    if not s: con.close(); abort(404)
    items=con.execute("SELECT si.*,COALESCE((SELECT SUM(ri.qty) FROM return_items ri WHERE ri.sale_item_id=si.id),0) returned FROM sale_items si WHERE si.sale_id=?",(sid,)).fetchall()
    returns=con.execute("SELECT * FROM returns WHERE sale_id=? ORDER BY id DESC",(sid,)).fetchall(); con.close()
    body=r"""<div class="card"><div class="between"><b>{{s.receipt_no}}</b><span class="pill">{{s.created_at}}</span></div><p>Müşteri: {{s.customer or 'Müşterisiz'}}</p><div class="grid"><div><span class="muted">Toplam</span><h2>{{money(s.total)}}</h2></div><div><span class="muted">Ödenen</span><h2>{{money(s.paid)}}</h2></div><div><span class="muted">Borç</span><h2>{{money(s.debt)}}</h2></div></div><div class="tablewrap"><table><tr><th>Ürün</th><th>Miktar</th><th>İade</th><th>Birim fiyat</th><th>Tutar</th></tr>{% for i in items %}<tr><td>{{i.product_name}}</td><td>{{i.qty}}</td><td>{{i.returned}}</td><td>{{money(i.unit_price)}}</td><td>{{money(i.line_total)}}</td></tr>{% endfor %}</table></div></div>
    <div class="card"><b>Ürün iadesi</b><form method="post" action="/return/{{s.id}}"><input type="hidden" name="_csrf" value="{{csrf()}}"><label>İade edilecek ürün</label><select name="item_id">{% for i in items if i.qty-i.returned>0 %}<option value="{{i.id}}">{{i.product_name}} · Kalan {{i.qty-i.returned}}</option>{% endfor %}</select><label>İade miktarı</label><input name="qty" type="number" step=".001" min=".001" required><label>İade nedeni</label><input name="reason"><button class="danger" style="margin-top:10px">İadeyi kaydet</button></form><p class="muted small">İade edilen ürün stoğa eklenir; iade tutarı müşterinin borcundan mahsup edilir veya kasa çıkışı olarak kaydedilir.</p></div>
    <div class="card"><b>İade geçmişi</b>{% for r in returns %}<p>{{r.created_at}} · {{money(r.amount)}} · {{r.reason}}</p>{% else %}<p class="muted">İade yok.</p>{% endfor %}</div>"""
    return page("Satış Detayı",body,s=s,items=items,returns=returns)

@app.post("/return/<int:sid>")
@login_required
def process_return(sid):
    item_id=request.form.get("item_id"); qty=num(request.form.get("qty")); con=db()
    s=con.execute("SELECT * FROM sales WHERE id=?",(sid,)).fetchone()
    item=con.execute("SELECT * FROM sale_items WHERE id=? AND sale_id=?",(item_id,sid)).fetchone()
    if not s or not item or qty<=0: con.close(); flash("İade bilgileri hatalı."); return redirect(url_for("sale_detail",sid=sid))
    already=con.execute("SELECT COALESCE(SUM(qty),0) n FROM return_items WHERE sale_item_id=?",(item_id,)).fetchone()["n"]
    if qty>item["qty"]-already: con.close(); flash("İade miktarı satılan kalan miktarı aşamaz."); return redirect(url_for("sale_detail",sid=sid))
    amount=qty*item["unit_price"]
    try:
        con.execute("BEGIN IMMEDIATE")
        cur=con.execute("INSERT INTO returns(sale_id,amount,reason,created_by,created_at) VALUES(?,?,?,?,?)",(sid,amount,request.form.get("reason",""),session["uid"],now()))
        rid=cur.lastrowid
        con.execute("INSERT INTO return_items(return_id,sale_item_id,qty,amount) VALUES(?,?,?,?)",(rid,item_id,qty,amount))
        if item["product_id"]:
            con.execute("UPDATE products SET stock=stock+? WHERE id=?",(qty,item["product_id"]))
            con.execute("INSERT INTO stock_moves(product_id,kind,qty,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(item["product_id"],"İade",qty,s["receipt_no"],session["uid"],now()))
        # Önce ödenmemiş borçtan mahsup et; kalan iade nakit/kasa çıkışıdır.
        debt_part=min(s["debt"],amount); cash_part=amount-debt_part
        if s["customer_id"] and debt_part:
            con.execute("UPDATE customers SET balance=MAX(0,balance-?) WHERE id=?",(debt_part,s["customer_id"]))
        if cash_part:
            con.execute("INSERT INTO cash_moves(kind,title,amount,ref_type,ref_id,created_by,created_at) VALUES('Çıkış',? ,?,'İade',?,?,?)",(s["receipt_no"],cash_part,sid,session["uid"],now()))
        con.execute("UPDATE sales SET debt=MAX(0,debt-?),paid=MAX(0,paid-?) WHERE id=?",(debt_part,cash_part,sid))
        con.commit(); con.close(); log("Satış iadesi",f"{s['receipt_no']} {amount}"); flash("İade kaydedildi."); return redirect(url_for("sale_detail",sid=sid))
    except Exception:
        con.rollback(); con.close(); raise

@app.route("/expenses",methods=["GET","POST"])
@login_required
def expenses():
    con=db()
    if request.method=="POST":
        amount=num(request.form.get("amount"))
        if amount>0:
            cur=con.execute("INSERT INTO expenses(title,category,amount,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(request.form.get("title","").strip(),request.form.get("category",""),amount,request.form.get("note",""),session["uid"],now()))
            con.execute("INSERT INTO cash_moves(kind,title,amount,ref_type,ref_id,created_by,created_at) VALUES('Çıkış',? ,?,'Gider',?,?,?)",(request.form.get("title",""),amount,cur.lastrowid,session["uid"],now())); con.commit(); flash("Gider kaydedildi."); log("Gider",str(amount))
    rows=con.execute("SELECT * FROM expenses ORDER BY id DESC LIMIT 150").fetchall(); con.close()
    body=r"""<div class="card"><b>Gider ekle</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Gider adı</label><input name="title" required></div><div><label>Kategori</label><select name="category"><option>Personel</option><option>Kira</option><option>Fatura</option><option>Nakliye</option><option>Alışveriş</option><option>Diğer</option></select></div><div><label>Tutar</label><input name="amount" type="number" step=".01" min=".01" required></div><div><label>Açıklama</label><input name="note"></div></div><button style="margin-top:10px">Gider kaydet</button></form></div>
    <div class="card"><b>Son giderler</b><div class="tablewrap"><table><tr><th>Tarih</th><th>Gider</th><th>Kategori</th><th>Tutar</th></tr>{% for e in rows %}<tr><td>{{e.created_at}}</td><td>{{e.title}}</td><td>{{e.category}}</td><td class="badtxt">{{money(e.amount)}}</td></tr>{% endfor %}</table></div></div>"""
    return page("Gider Yönetimi",body,rows=rows)

@app.route("/cash",methods=["GET","POST"])
@login_required
def cash():
    con=db()
    if request.method=="POST":
        amount=num(request.form.get("amount")); kind=request.form.get("kind")
        if amount>0 and kind in ("Giriş","Çıkış"):
            con.execute("INSERT INTO cash_moves(kind,title,amount,ref_type,created_by,created_at) VALUES(?,?,?,'Manuel',?,?)",(kind,request.form.get("title",""),amount,session["uid"],now())); con.commit(); flash("Kasa hareketi kaydedildi."); log("Manuel kasa",f"{kind} {amount}")
    rows=con.execute("SELECT * FROM cash_moves ORDER BY id DESC LIMIT 200").fetchall()
    totals=con.execute("SELECT COALESCE(SUM(CASE WHEN kind='Giriş' THEN amount ELSE -amount END),0) balance,COALESCE(SUM(CASE WHEN kind='Giriş' THEN amount ELSE 0 END),0) ins,COALESCE(SUM(CASE WHEN kind='Çıkış' THEN amount ELSE 0 END),0) outs FROM cash_moves").fetchone(); con.close()
    body=r"""<div class="grid"><div class="card"><div class="metric-label">Net kasa hareketi</div><div class="metric">{{money(t.balance)}}</div></div><div class="card"><div class="metric-label">Toplam giriş</div><div class="metric goodtxt">{{money(t.ins)}}</div></div><div class="card"><div class="metric-label">Toplam çıkış</div><div class="metric badtxt">{{money(t.outs)}}</div></div></div>
    <div class="card"><b>Manuel kasa hareketi</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Tür</label><select name="kind"><option>Giriş</option><option>Çıkış</option></select></div><div><label>Tutar</label><input name="amount" type="number" step=".01" min=".01" required></div><div style="grid-column:1/-1"><label>Açıklama</label><input name="title" required></div></div><button style="margin-top:10px">Hareket ekle</button></form></div>
    <div class="card"><b>Kasa hareketleri</b><div class="tablewrap"><table><tr><th>Tarih</th><th>Tür</th><th>Açıklama</th><th>Tutar</th><th>Referans</th></tr>{% for r in rows %}<tr><td>{{r.created_at}}</td><td>{{r.kind}}</td><td>{{r.title}}</td><td class="{{'goodtxt' if r.kind=='Giriş' else 'badtxt'}}">{{money(r.amount)}}</td><td>{{r.ref_type}}</td></tr>{% endfor %}</table></div></div>"""
    return page("Kasa Yönetimi",body,rows=rows,t=totals)

@app.route("/suppliers",methods=["GET","POST"])
@login_required
def suppliers():
    con=db()
    if request.method=="POST":
        name=request.form.get("name","").strip()
        if name: con.execute("INSERT INTO suppliers(name,phone,email,notes,created_at) VALUES(?,?,?,?,?)",(name,request.form.get("phone",""),request.form.get("email",""),request.form.get("notes",""),now())); con.commit(); flash("Tedarikçi eklendi.")
    rows=con.execute("SELECT * FROM suppliers ORDER BY name").fetchall(); con.close()
    body=r"""<div class="card"><b>Tedarikçi ekle</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Firma adı</label><input name="name" required></div><div><label>Telefon</label><input name="phone"></div><div><label>E-posta</label><input name="email"></div><div><label>Not</label><input name="notes"></div></div><button style="margin-top:10px">Kaydet</button></form></div><div class="card"><div class="tablewrap"><table><tr><th>Firma</th><th>Telefon</th><th>E-posta</th><th>Not</th></tr>{% for r in rows %}<tr><td>{{r.name}}</td><td>{{r.phone}}</td><td>{{r.email}}</td><td>{{r.notes}}</td></tr>{% endfor %}</table></div></div>"""
    return page("Tedarikçiler",body,rows=rows)

@app.route("/purchases",methods=["GET","POST"])
@login_required
def purchases():
    con=db()
    if request.method=="POST":
        pid=request.form.get("product_id"); qty=num(request.form.get("qty")); cost=num(request.form.get("cost")); sid=request.form.get("supplier_id") or None
        p=con.execute("SELECT * FROM products WHERE id=? AND archived=0",(pid,)).fetchone()
        if p and qty>0 and cost>=0:
            try:
                con.execute("BEGIN IMMEDIATE")
                cur=con.execute("INSERT INTO purchase_orders(supplier_id,status,total,note,created_at) VALUES(?,'Tamamlandı',?,?,?)",(sid,qty*cost,request.form.get("note",""),now()))
                oid=cur.lastrowid; con.execute("INSERT INTO purchase_items(order_id,product_id,qty,unit_cost) VALUES(?,?,?,?)",(oid,pid,qty,cost))
                con.execute("UPDATE products SET stock=stock+?,buy_price=? WHERE id=?",(qty,cost,pid))
                con.execute("INSERT INTO stock_moves(product_id,kind,qty,note,created_by,created_at) VALUES(?,?,?,?,?,?)",(pid,"Mal kabul",qty,"Sipariş #"+str(oid),session["uid"],now()))
                con.commit(); flash("Mal kabul tamamlandı."); log("Mal kabul",str(oid))
            except Exception: con.rollback(); raise
    products=con.execute("SELECT id,name,stock FROM products WHERE archived=0 ORDER BY name").fetchall()
    suppliers=con.execute("SELECT * FROM suppliers ORDER BY name").fetchall()
    rows=con.execute("SELECT po.*,s.name supplier FROM purchase_orders po LEFT JOIN suppliers s ON s.id=po.supplier_id ORDER BY po.id DESC LIMIT 100").fetchall(); con.close()
    body=r"""<div class="card"><b>Mal kabul / stok alışı</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Ürün</label><select name="product_id">{% for p in products %}<option value="{{p.id}}">{{p.name}} · Stok {{p.stock}}</option>{% endfor %}</select></div><div><label>Tedarikçi</label><select name="supplier_id"><option value="">Belirtilmedi</option>{% for s in suppliers %}<option value="{{s.id}}">{{s.name}}</option>{% endfor %}</select></div><div><label>Miktar</label><input name="qty" type="number" step=".001" min=".001" required></div><div><label>Birim alış fiyatı</label><input name="cost" type="number" step=".01" min="0" required></div></div><label>Not</label><input name="note"><button style="margin-top:10px">Mal kabul et</button></form></div><div class="card"><b>Mal kabul geçmişi</b><div class="tablewrap"><table><tr><th>No</th><th>Tedarikçi</th><th>Durum</th><th>Toplam</th><th>Tarih</th></tr>{% for r in rows %}<tr><td>#{{r.id}}</td><td>{{r.supplier or '-'}}</td><td>{{r.status}}</td><td>{{money(r.total)}}</td><td>{{r.created_at}}</td></tr>{% endfor %}</table></div></div>"""
    return page("Mal Kabul & Satın Alma",body,products=products,suppliers=suppliers,rows=rows)

@app.route("/reports")
@login_required
def reports():
    start=request.args.get("start",(date.today()-timedelta(days=29)).isoformat()); end=request.args.get("end",date.today().isoformat())
    con=db()
    sales=con.execute("SELECT COUNT(*) n,COALESCE(SUM(total),0) total,COALESCE(SUM(paid),0) paid,COALESCE(SUM(debt),0) debt FROM sales WHERE date(created_at) BETWEEN ? AND ?",(start,end)).fetchone()
    exp=con.execute("SELECT COALESCE(SUM(amount),0) v FROM expenses WHERE date(created_at) BETWEEN ? AND ?",(start,end)).fetchone()["v"]
    gross=con.execute("SELECT COALESCE(SUM((si.unit_price-si.unit_cost)*si.qty),0) v FROM sale_items si JOIN sales s ON s.id=si.sale_id WHERE date(s.created_at) BETWEEN ? AND ?",(start,end)).fetchone()["v"]
    best=con.execute("SELECT product_name,SUM(qty) qty,SUM(line_total) total FROM sale_items si JOIN sales s ON s.id=si.sale_id WHERE date(s.created_at) BETWEEN ? AND ? GROUP BY product_name ORDER BY qty DESC LIMIT 10",(start,end)).fetchall()
    daily=con.execute("SELECT date(created_at) day,SUM(total) total FROM sales WHERE date(created_at) BETWEEN ? AND ? GROUP BY date(created_at) ORDER BY day",(start,end)).fetchall(); con.close()
    maxv=max([r["total"] for r in daily] or [1])
    body=r"""<div class="card"><form class="row"><div><label>Başlangıç</label><input type="date" name="start" value="{{start}}"></div><div><label>Bitiş</label><input type="date" name="end" value="{{end}}"></div><div style="align-self:end"><button>Raporu getir</button></div><div style="align-self:end"><a class="btn secondary" href="/export/sales?start={{start}}&end={{end}}">CSV indir</a></div></form></div>
    <div class="grid"><div class="card"><div class="metric-label">Satış adedi</div><div class="metric">{{s.n}}</div></div><div class="card"><div class="metric-label">Ciro</div><div class="metric">{{money(s.total)}}</div></div><div class="card"><div class="metric-label">Tahsilat</div><div class="metric">{{money(s.paid)}}</div></div><div class="card"><div class="metric-label">Veresiye</div><div class="metric">{{money(s.debt)}}</div></div><div class="card"><div class="metric-label">Gider</div><div class="metric badtxt">{{money(exp)}}</div></div><div class="card"><div class="metric-label">Ürün brüt kârı</div><div class="metric goodtxt">{{money(gross)}}</div></div></div>
    <div class="card"><b>Günlük ciro</b>{% for d in daily %}<div style="padding:8px 0"><div class="between"><span>{{d.day}}</span><b>{{money(d.total)}}</b></div><div class="bar"><i style="width:{{(d.total/maxv*100)|round(1)}}%"></i></div></div>{% else %}<p class="muted">Bu aralıkta satış yok.</p>{% endfor %}</div>
    <div class="card"><b>En çok satılan ürünler</b><div class="tablewrap"><table><tr><th>Ürün</th><th>Miktar</th><th>Ciro</th></tr>{% for b in best %}<tr><td>{{b.product_name}}</td><td>{{b.qty}}</td><td>{{money(b.total)}}</td></tr>{% endfor %}</table></div></div>
    <p class="muted small">Ürün brüt kârı, satış kalemlerindeki kayıtlı alış maliyeti üzerinden hesaplanır; kira, personel ve diğer işletme giderleri düşülmüş net kâr değildir.</p>"""
    return page("Raporlama Merkezi",body,start=start,end=end,s=sales,exp=exp,gross=gross,best=best,daily=daily,maxv=maxv)

@app.route("/export/sales")
@login_required
def export_sales():
    start=request.args.get("start","2000-01-01"); end=request.args.get("end","2100-01-01")
    con=db(); rows=con.execute("SELECT s.receipt_no,c.name,s.subtotal,s.discount,s.total,s.paid,s.debt,s.payment_method,s.created_at FROM sales s LEFT JOIN customers c ON c.id=s.customer_id WHERE date(s.created_at) BETWEEN ? AND ? ORDER BY s.id",(start,end)).fetchall(); con.close()
    out=io.StringIO(); w=csv.writer(out); w.writerow(["Fiş","Müşteri","Ara Toplam","İndirim","Toplam","Ödenen","Borç","Yöntem","Tarih"])
    for r in rows:w.writerow(list(r))
    data=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8")); data.seek(0)
    return send_file(data,mimetype="text/csv",as_attachment=True,download_name="cepesnaf_satis_raporu.csv")

@app.route("/users",methods=["GET","POST"])
@admin_required
def users():
    con=db()
    if request.method=="POST":
        username=request.form.get("username","").strip(); password=request.form.get("password",""); role=request.form.get("role","staff")
        if len(username)<3 or len(password)<8 or role not in ("admin","staff"): flash("Kullanıcı adı en az 3, şifre en az 8 karakter olmalı.")
        else:
            salt,digest=hash_password(password)
            try: con.execute("INSERT INTO users(username,password_hash,salt,role,created_at) VALUES(?,?,?,?,?)",(username,digest,salt,role,now())); con.commit(); flash("Personel hesabı oluşturuldu."); log("Personel eklendi",username)
            except sqlite3.IntegrityError: flash("Bu kullanıcı adı zaten kullanılıyor.")
    rows=con.execute("SELECT id,username,role,active,created_at FROM users ORDER BY id").fetchall(); con.close()
    body=r"""<div class="card"><b>Personel hesabı oluştur</b><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><div class="formgrid"><div><label>Kullanıcı adı</label><input name="username" required></div><div><label>Şifre</label><input name="password" type="password" minlength="8" required></div><div><label>Rol</label><select name="role"><option value="staff">Personel</option><option value="admin">Yönetici</option></select></div></div><button style="margin-top:10px">Hesap oluştur</button></form></div>
    <div class="card"><b>Kullanıcılar</b><div class="tablewrap"><table><tr><th>Kullanıcı</th><th>Rol</th><th>Durum</th><th>İşlem</th></tr>{% for u in rows %}<tr><td>{{u.username}}</td><td>{{u.role}}</td><td>{{'Aktif' if u.active else 'Pasif'}}</td><td>{% if u.id!=session_uid %}<form method="post" action="/user/{{u.id}}/toggle"><input type="hidden" name="_csrf" value="{{csrf()}}"><button class="secondary">{{'Pasifleştir' if u.active else 'Etkinleştir'}}</button></form>{% else %}Mevcut hesap{% endif %}</td></tr>{% endfor %}</table></div></div>"""
    return page("Personel & Yetki Yönetimi",body,rows=rows,session_uid=session["uid"])

@app.post("/user/<int:uid>/toggle")
@admin_required
def user_toggle(uid):
    if uid==session["uid"]: flash("Kendi hesabınızı buradan kapatamazsınız.")
    else:
        con=db(); con.execute("UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?",(uid,)); con.commit(); con.close(); flash("Personel durumu değiştirildi."); log("Personel durumu",str(uid))
    return redirect(url_for("users"))

@app.route("/audit")
@admin_required
def audit():
    con=db(); rows=con.execute("SELECT a.*,u.username FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 250").fetchall(); con.close()
    body=r"""<div class="card"><div class="tablewrap"><table><tr><th>Tarih</th><th>Kullanıcı</th><th>İşlem</th><th>Detay</th></tr>{% for r in rows %}<tr><td>{{r.created_at}}</td><td>{{r.username or '-'}}</td><td>{{r.action}}</td><td>{{r.detail}}</td></tr>{% endfor %}</table></div></div>"""
    return page("İşlem Kayıtları",body,rows=rows)

@app.route("/backup",methods=["GET","POST"])
@admin_required
def backup():
    if request.method=="POST":
        stamp=datetime.now().strftime("%Y%m%d_%H%M%S"); dest=os.path.join(BACKUP_DIR,"cepesnaf_"+stamp+".db")
        con=db()
        try:
            target=sqlite3.connect(dest); con.backup(target); target.close(); flash("Yedek oluşturuldu: "+os.path.basename(dest)); log("Yedek oluşturuldu",dest)
        finally: con.close()
    files=sorted([f for f in os.listdir(BACKUP_DIR) if f.endswith(".db")],reverse=True)
    body=r"""<div class="card"><b>Veritabanı yedekleme</b><p class="muted">Yedekler uygulama klasöründeki cepesnaf_backups dizinine kaydedilir. Telefonun depolama alanına ayrıca kopyalayın.</p><form method="post"><input type="hidden" name="_csrf" value="{{csrf()}}"><button>Şimdi yedek oluştur</button></form></div><div class="card"><b>Mevcut yedekler</b>{% for f in files %}<div class="between" style="padding:9px 0;border-bottom:1px solid #263653"><span>{{f}}</span><a class="btn secondary" href="/backup/download/{{f}}">İndir</a></div>{% else %}<p class="muted">Henüz yedek yok.</p>{% endfor %}</div>"""
    return page("Yedekleme Merkezi",body,files=files)

@app.route("/backup/download/<path:filename>")
@admin_required
def backup_download(filename):
    if os.path.basename(filename)!=filename or not filename.endswith(".db"): abort(400)
    path=os.path.join(BACKUP_DIR,filename)
    if not os.path.isfile(path): abort(404)
    return send_file(path,as_attachment=True,download_name=filename)

@app.errorhandler(403)
def forbidden(e): return page("Yetki Gerekli","<div class='card'>Bu sayfaya erişim yetkiniz yok.</div>"),403
@app.errorhandler(404)
def missing(e): return page("Bulunamadı","<div class='card'>İstenen kayıt veya sayfa bulunamadı.</div>"),404
@app.errorhandler(400)
def bad_request(e): return page("İstek Hatası","<div class='card'>Güvenlik veya istek doğrulaması başarısız. Geri dönüp sayfayı yenileyin.</div>"),400

if __name__=="__main__":
    init_db()
    print("\\nCEPESNAF INFINITY V8.0 başlatılıyor...")
    print("Tarayıcı: http://127.0.0.1:5000 (aynı Wi-Fi: http://TELEFON_IP:5000)")
    print("Aynı Wi-Fi ağındaki cihazlar için host=0.0.0.0 kullanılabilir.")
    app.run(host="127.0.0.1",port=5000,debug=False,threaded=True)
