from flask import Flask, render_template_string, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import joblib, os
from datetime import datetime
from sqlalchemy.exc import IntegrityError

app = Flask(__name__)
app.config['SECRET_KEY'] = 'nanmudhalvan_secure_key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///scam.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ================== MODELS ==================
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120))
    email = db.Column(db.String(120), unique=True)
    password = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class History(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    email_text = db.Column(db.Text)
    result = db.Column(db.String(20))
    confidence = db.Column(db.Float)
    keywords = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# ================== ML ==================
MODEL_FILE = "model.pkl"
VEC_FILE = "vector.pkl"

def train_model():
    emails = [
        "win money now click link",
        "urgent account verification required",
        "bank alert suspicious login",
        "free offer claim now",
        "reset your password immediately",
        "meeting schedule for tomorrow",
        "project submission details attached",
        "invoice for your recent purchase",
        "team meeting agenda",
        "salary credited successfully"
    ]
    labels = [1,1,1,1,1,0,0,0,0,0]

    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1,2))
    X = vectorizer.fit_transform(emails)

    model = LogisticRegression(max_iter=2000)
    model.fit(X, labels)

    joblib.dump(model, MODEL_FILE)
    joblib.dump(vectorizer, VEC_FILE)

if not os.path.exists(MODEL_FILE):
    train_model()

model = joblib.load(MODEL_FILE)
vectorizer = joblib.load(VEC_FILE)

# ================== BASE TEMPLATE ==================
BASE = """
<!DOCTYPE html>
<html>
<head>
<title>AI Scam Detector</title>
<style>
body{margin:0;font-family:Segoe UI;background:#f2f5f9}
nav{background:#0d6efd;padding:15px;display:flex;justify-content:space-between;align-items:center}
nav a{color:white;text-decoration:none;margin-left:15px;font-weight:600}
.container{padding:40px}
.card{background:white;padding:30px;border-radius:12px;box-shadow:0 8px 20px rgba(0,0,0,.08);margin-bottom:20px}
button{background:#0d6efd;color:white;border:none;padding:12px 20px;border-radius:8px;font-size:15px}
input,textarea{width:100%;padding:12px;margin-top:10px;border-radius:8px;border:1px solid #ccc}
.badge-scam{background:#dc3545;color:white;padding:6px 12px;border-radius:20px}
.badge-safe{background:#198754;color:white;padding:6px 12px;border-radius:20px}
small{color:#6c757d}
.flash{color:red}
</style>
</head>
<body>
<nav>
<b>AI Scam Email Detection</b>
<div>
<a href="/">Home</a>
<a href="/how">How It Works</a>
<a href="/awareness">Awareness</a>
{% if current_user.is_authenticated %}
<a href="/dashboard">Dashboard</a>
<a href="/detect">Detect</a>
<a href="/history">History</a>
<a href="/logout">Logout</a>
{% else %}
<a href="/login">Login</a>
<a href="/signup">Signup</a>
{% endif %}
</div>
</nav>
<div class="container">
{% for m in get_flashed_messages() %}<p class="flash">{{m}}</p>{% endfor %}
{{content|safe}}
</div>
</body>
</html>
"""

# ================== ROUTES ==================
@app.route("/")
def home():
    return render_template_string(BASE, content="""
    <div class="card">
    <h1>Protect Yourself from Scam Emails</h1>
    <p>AI-powered phishing & scam detection platform</p>
    <a href="/detect"><button>Start Detection</button></a>
    </div>
    """)

@app.route("/signup", methods=["GET","POST"])
def signup():
    if request.method=="POST":
        try:
            user = User(
                name=request.form["name"],
                email=request.form["email"].lower(),
                password=generate_password_hash(request.form["password"])
            )
            db.session.add(user)
            db.session.commit()
            flash("Account created successfully")
            return redirect("/login")
        except IntegrityError:
            db.session.rollback()
            flash("Email already exists")
    return render_template_string(BASE, content="""
    <div class="card">
    <h2>Signup</h2>
    <form method="post">
    <input name="name" required placeholder="Full Name">
    <input name="email" required placeholder="Email">
    <input type="password" name="password" required placeholder="Password">
    <button>Create Account</button>
    </form></div>
    """)

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        user = User.query.filter_by(email=request.form["email"].lower()).first()
        if user and check_password_hash(user.password, request.form["password"]):
            login_user(user)
            return redirect("/dashboard")
        flash("Invalid credentials")
    return render_template_string(BASE, content="""
    <div class="card">
    <h2>Login</h2>
    <form method="post">
    <input name="email" required placeholder="Email">
    <input type="password" name="password" required placeholder="Password">
    <button>Login</button>
    </form></div>
    """)

@app.route("/dashboard")
@login_required
def dashboard():
    total = History.query.filter_by(user_id=current_user.id).count()
    return render_template_string(BASE, content=f"""
    <div class="card">
    <h2>Welcome, {current_user.name}</h2>
    <p>Total Emails Scanned: <b>{total}</b></p>
    </div>
    """)

@app.route("/detect", methods=["GET","POST"])
@login_required
def detect():
    output=""
    if request.method=="POST":
        text = request.form["email"]
        X = vectorizer.transform([text])
        prob = model.predict_proba(X)[0][1]
        scam = prob >= 0.5

        features = vectorizer.get_feature_names_out()
        scores = X.toarray()[0]
        keywords = ", ".join([features[i] for i in scores.argsort()[-5:][::-1] if scores[i]>0])

        db.session.add(History(
            user_id=current_user.id,
            email_text=text,
            result="Scam" if scam else "Safe",
            confidence=round(prob*100,2),
            keywords=keywords
        ))
        db.session.commit()

        badge = "badge-scam" if scam else "badge-safe"
        label = "SCAM EMAIL" if scam else "SAFE EMAIL"

        output = f"""
        <h3><span class="{badge}">{label}</span></h3>
        <p><b>Confidence:</b> {round(prob*100,2)}%</p>
        <p><b>Risk Keywords:</b> {keywords}</p>
        <small>This prediction is based on AI text pattern analysis.</small>
        """

    return render_template_string(BASE, content=f"""
    <div class="card">
    <h2>Email Analysis</h2>
    <form method="post">
    <textarea name="email" rows="6" required placeholder="Paste email content here"></textarea>
    <button>Analyze Email</button>
    </form>
    {output}
    </div>
    """)

@app.route("/history")
@login_required
def history():
    rows = History.query.filter_by(user_id=current_user.id).order_by(History.created_at.desc()).all()
    content = "<div class='card'><h2>Detection History</h2>"
    for r in rows:
        content += f"<p><b>{r.result}</b> | {r.confidence}%<br><small>{r.created_at}</small></p><hr>"
    content += "</div>"
    return render_template_string(BASE, content=content)

@app.route("/how")
def how():
    return render_template_string(BASE, content="""
    <div class="card">
    <h2>How It Works</h2>
    <p>The system uses Machine Learning and NLP to analyze email content and identify scam patterns.</p>
    </div>
    """)

@app.route("/awareness")
def awareness():
    return render_template_string(BASE, content="""
    <div class="card">
    <h2>Scam Awareness Tips</h2>
    <ul>
    <li>Never click unknown links</li>
    <li>Do not share OTP or passwords</li>
    <li>Check sender email carefully</li>
    </ul>
    </div>
    """)

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect("/")

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
