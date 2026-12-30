import base64, hashlib, hmac, os, re, sqlite3
from datetime import datetime
import joblib, pandas as pd, streamlit as st

st.set_page_config(page_title="ChurnGuard", page_icon="📶", layout="wide")
LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="16" fill="#4f46e5"/>
<path d="M14 48V38M26 48V30M38 48V22M50 48V14" stroke="#fff" stroke-width="7" stroke-linecap="round"/></svg>"""
LOGO_SRC = "data:image/svg+xml;base64," + base64.b64encode(LOGO.encode()).decode()

def brand():
    st.markdown(f'<div class="brand"><img src="{LOGO_SRC}" width="44">ChurnGuard</div>',
                unsafe_allow_html=True)

THEMES = {"Indigo": ("#312e81", "#4f46e5"), "Teal": ("#134e4a", "#0f766e"),
          "Rose": ("#881337", "#e11d48"), "Slate": ("#0f172a", "#475569")}

def style(dark):
    deep, accent = THEMES[st.session_state.get("theme", "Indigo")]
    bg, card, text, line = (("#0b1020", "#151b2f", "#e5e7eb", "#2c3552") if dark
                            else ("#f5f6fb", "#ffffff", "#1f2937", "#d9dcea"))
    st.markdown(f"""<style>
.stApp, [data-testid="stHeader"] {{background:{bg}; color:{text};}}
[data-testid="stSidebar"], [data-testid="stForm"], div[data-baseweb="popover"] ul,
div[data-baseweb="input"], div[data-baseweb="base-input"], div[data-baseweb="select"] > div,
[data-testid="stNumberInput"] button {{background:{card}; color:{text}; border-color:{line};}}
.stApp h1, .stApp h2, .stApp h3, .stApp p, .stApp label, .stApp li, .stApp th, .stApp td,
.stApp input, [data-testid="stMetricValue"], div[data-baseweb="popover"] li {{color:{text};}}
[data-testid^="stBaseButton-secondary"] {{background:{card}; border-color:{line};}}
[data-testid^="stBaseButton-primary"] {{background:{accent}; border-color:{accent};}}
[data-testid^="stBaseButton-primary"] p {{color:#fff !important;}}
.block-container {{max-width:1100px; padding-top:3.5rem;}}
.brand {{display:flex; gap:.7rem; align-items:center; font-size:1.6rem; font-weight:700; margin-bottom:1rem;}}
.hero {{background:linear-gradient(120deg,{deep},{accent}); padding:1.5rem 1.8rem;
       border-radius:16px; margin-bottom:1.2rem; box-shadow:0 8px 24px #00000030;}}
.stApp .hero h2, .stApp .hero p {{color:#fff; margin:0; padding:0;}}
[data-testid="stMetric"] {{background:{card}; border:1px solid {line}; border-left:5px solid {accent};
       border-radius:12px; padding:.8rem 1rem;}}
[data-testid="stFileUploaderDropzone"] {{background:{card}; color:{text};}}
.stApp [data-testid="stFileUploaderDropzone"] span, .stApp small,
button[data-baseweb="tab"] p {{color:{text};}}
.stApp th, .stApp td {{border-color:{line} !important;}}
[data-testid="stVerticalBlockBorderWrapper"] {{border-radius:14px;}}
.stButton button, .stDownloadButton button {{border-radius:10px;}}
</style>""", unsafe_allow_html=True)

def hero(title, text):
    st.markdown(f'<div class="hero"><h2>{title}</h2><p>{text}</p></div>',
                unsafe_allow_html=True)

def db(sql, args=()):
    con = sqlite3.connect("users.db")
    with con:
        rows = con.execute(sql, args).fetchall()
    con.close()
    return rows

db("CREATE TABLE IF NOT EXISTS accounts (name TEXT PRIMARY KEY, salt BLOB, hash BLOB, approved INTEGER)")
db("CREATE TABLE IF NOT EXISTS history (time TEXT, user TEXT, customer TEXT, risk REAL, result TEXT)")

db("CREATE TABLE IF NOT EXISTS activity (name TEXT PRIMARY KEY, joined TEXT, last_login TEXT, last_seen TEXT)")
db("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")

def setting(key, default):
    found = db("SELECT value FROM settings WHERE key=?", (key,))
    return found[0][0] if found else default

def save_setting(key, value):
    db("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, str(value)))

def create_user(name, password):
    if not re.fullmatch(r"[a-z0-9_.]{3,20}", name):
        return "Username: 3 to 20 letters, numbers, dots or underscores."
    if len(password) < 8:
        return "Password must have 8+ characters."
    if name == "admin" or db("SELECT 1 FROM accounts WHERE name=?", (name,)):
        return "That username is taken."
    salt = os.urandom(16)
    db("INSERT INTO accounts VALUES (?,?,?,1)", (name, salt, hashed(password, salt)))
    db("INSERT OR REPLACE INTO activity VALUES (?,?,NULL,NULL)", (name, now()))
    return None

def hashed(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)

admin_password = st.secrets.get("APP_PASSWORD")
if not admin_password:
    st.error("Set APP_PASSWORD in the app secrets to use this app.")
    st.stop()

st.sidebar.toggle("🌙 Dark mode", key="dark")
st.sidebar.selectbox("🎨 Colour theme", list(THEMES), key="theme")
style(st.session_state["dark"])

# ---------- Sign in / Sign up ----------
if "user" not in st.session_state:
    _, mid, _ = st.columns([1, 1.6, 1])
    with mid:
        brand()
        hero("Welcome", "Spot customers at risk of leaving")
        sign_in, sign_up = st.tabs(["Sign in", "Sign up"])
        with sign_in.form("login"):
            name = st.text_input("Username").strip().lower()
            password = st.text_input("Password", type="password")
            go = st.form_submit_button("Sign in", type="primary", use_container_width=True)
        with sign_up.form("signup", clear_on_submit=True):
            new = st.text_input("Choose a username").strip().lower()
            pw = st.text_input("Choose a password (8+ characters)", type="password")
            pw2 = st.text_input("Repeat password", type="password")
            join = st.form_submit_button("Create account", type="primary", use_container_width=True)
        if join:
            problem = "Passwords do not match." if pw != pw2 else create_user(new, pw)
            if problem:
                sign_up.error(problem)
            else:
                sign_up.success("Account created. You can sign in now.")
        if go:
            if name == "admin":
                valid, approved = hmac.compare_digest(password.encode(), admin_password.encode()), 1
            else:
                found = db("SELECT salt, hash, approved FROM accounts WHERE name=?", (name,))
                valid = bool(found) and hmac.compare_digest(
                    hashed(password, found[0][0]), found[0][1])
                approved = valid and found[0][2]
            if valid and approved:
                st.session_state["user"] = name
                db("INSERT OR IGNORE INTO activity VALUES (?,?,NULL,NULL)", (name, now()))
                db("UPDATE activity SET last_login=?, last_seen=? WHERE name=?", (now(), now(), name))
                st.rerun()
            sign_in.error("This account is blocked." if valid else "Wrong username or password")
    st.stop()

user = st.session_state["user"]
is_admin = user == "admin"
with st.sidebar:
    brand()
    st.caption(f"Signed in as **{user}**")
    pages = ["Dashboard", "Predict", "Bulk check", "History"]
    pages += ["Admin portal"] if is_admin else ["My account"]
    page = st.radio("Menu", pages)
    if st.button("Sign out", use_container_width=True):
        del st.session_state["user"]
        st.rerun()

# A blocked or removed user loses access on the next click
if not is_admin:
    if not db("SELECT 1 FROM accounts WHERE name=? AND approved=1", (user,)):
        del st.session_state["user"]
        st.rerun()
    db("UPDATE activity SET last_seen=? WHERE name=?", (now(), user))

def history_table():
    sql = "SELECT time, user, customer, risk, result FROM history"
    args = ()
    if not is_admin:
        sql, args = sql + " WHERE user=?", (user,)
    return pd.DataFrame(db(sql + " ORDER BY time DESC", args),
                        columns=["Time", "User", "Customer ID", "Risk %", "Result"])

bundle = st.cache_resource(joblib.load)("model.joblib")
threshold = int(setting("cut_off", round(bundle["threshold"] * 100))) / 100
if setting("note", ""):
    st.info(setting("note", ""))

# ---------- Dashboard ----------
if page == "Dashboard":
    hero(f"Hello, {user}", "Your churn overview at a glance")
    h = history_table()
    risky = int((h["Result"] == "At risk").sum())
    a, b, c = st.columns(3)
    a.metric("Customers checked", len(h))
    b.metric("At risk", risky)
    c.metric("At-risk share", f"{risky / len(h):.0%}" if len(h) else "-")
    if len(h):
        st.subheader("Highest-risk checks")
        st.table(h.sort_values("Risk %", ascending=False).head(5))
    else:
        st.info("No checks yet. Open Predict to run your first one.")
    st.stop()

# ---------- My account ----------
if page == "My account" and not is_admin:
    hero("My account", "Change your password")
    with st.form("mine", clear_on_submit=True):
        old = st.text_input("Current password", type="password")
        npw = st.text_input("New password (8+ characters)", type="password")
        if st.form_submit_button("Change password", type="primary"):
            salt, stored = db("SELECT salt, hash FROM accounts WHERE name=?", (user,))[0]
            if not hmac.compare_digest(hashed(old, salt), stored):
                st.error("Current password is wrong.")
            elif len(npw) < 8:
                st.error("Use 8+ characters.")
            else:
                salt = os.urandom(16)
                db("UPDATE accounts SET salt=?, hash=? WHERE name=?",
                   (salt, hashed(npw, salt), user))
                st.success("Password changed")
    st.stop()

# ---------- Bulk check ----------
if page == "Bulk check":
    hero("Bulk check", "Score many customers from one CSV file")
    file = st.file_uploader("Upload a customer CSV", type="csv")
    if file:
        try:
            df = pd.read_csv(file)
            X = df[bundle["columns"]].copy()
            for c in ["SeniorCitizen", "tenure", "MonthlyCharges", "TotalCharges"]:
                X[c] = pd.to_numeric(X[c].replace(r"^\s*$", None, regex=True))
            prob = bundle["pipe"].predict_proba(X)[:, 1]
        except (KeyError, ValueError, TypeError) as e:
            st.error(f"Could not read this file: {e}")
            st.stop()
        df["churn_risk_%"] = (prob * 100).round(1)
        df["at_risk"] = prob >= threshold
        df = df.sort_values("churn_risk_%", ascending=False)
        st.metric("At risk", f"{int(df['at_risk'].sum())} of {len(df)}")
        st.dataframe(df, hide_index=True)
        st.download_button("Download results", df.to_csv(index=False), "scores.csv")
    st.stop()

# ---------- History ----------
if page == "History":
    hero("Prediction history", "Checks made in this app")
    h = history_table()
    a, b, c = st.columns(3)
    a.metric("Total checks", len(h))
    b.metric("At risk", int((h["Result"] == "At risk").sum()))
    c.metric("Average risk", f"{h['Risk %'].mean():.0f}%" if len(h) else "-")
    st.table(h.head(100))
    st.download_button("Download CSV", h.to_csv(index=False), "history.csv")
    st.stop()

# ---------- Admin ----------
if page == "Admin portal" and is_admin:
    hero("Admin portal", "See who uses the app and manage it")
    users = pd.DataFrame(db("""SELECT a.name, a.approved, v.joined, v.last_login, v.last_seen,
        (SELECT COUNT(*) FROM history h WHERE h.user=a.name)
        FROM accounts a LEFT JOIN activity v ON v.name=a.name ORDER BY a.name"""),
        columns=["User", "Active", "Joined", "Last login", "Last seen", "Checks"])
    users["Active"] = users["Active"].map({1: "Yes", 0: "Blocked"})
    overview, manage, app_settings = st.tabs(["Overview", "Manage users", "App settings"])
    with overview:
        a, b, c = st.columns(3)
        a.metric("Users", len(users))
        b.metric("Blocked", int((users["Active"] == "Blocked").sum()))
        c.metric("Total checks", db("SELECT COUNT(*) FROM history")[0][0])
        st.table(users.fillna("-"))
        st.download_button("Download user list", users.to_csv(index=False), "users.csv")
    with manage:
        with st.form("add", clear_on_submit=True):
            st.subheader("Add user")
            new = st.text_input("Username").strip().lower()
            pw = st.text_input("Password", type="password")
            if st.form_submit_button("Create user", type="primary"):
                problem = create_user(new, pw)
                if problem:
                    st.error(problem)
                else:
                    st.rerun()
        if len(users):
            st.subheader("Edit user")
            target = st.selectbox("User", users["User"])
            with st.form("reset", clear_on_submit=True):
                npw = st.text_input("New password", type="password")
                if st.form_submit_button("Reset password"):
                    if len(npw) < 8:
                        st.error("Use 8+ characters.")
                    else:
                        salt = os.urandom(16)
                        db("UPDATE accounts SET salt=?, hash=? WHERE name=?",
                           (salt, hashed(npw, salt), target))
                        st.success(f"Password changed for {target}")
            x, y = st.columns(2)
            if x.button("Block / unblock", use_container_width=True):
                db("UPDATE accounts SET approved=1-approved WHERE name=?", (target,))
                st.rerun()
            if y.button("Delete user", use_container_width=True):
                db("DELETE FROM accounts WHERE name=?", (target,))
                db("DELETE FROM activity WHERE name=?", (target,))
                st.rerun()
    with app_settings:
        with st.form("settings"):
            note = st.text_input("Announcement shown to all users", setting("note", ""))
            cut_off = st.slider("Flag as at risk from (%)", 10, 90,
                                round(threshold * 100))
            if st.form_submit_button("Save", type="primary"):
                save_setting("note", note)
                save_setting("cut_off", cut_off)
                st.success("Saved")
    st.stop()

# ---------- Predict ----------
hero("Churn risk check", "Enter a customer's details to see how likely they are to leave")
customer_id = st.text_input("Customer ID (optional, saved in history)")
YN = ["No", "Yes"]

with st.container(border=True):
    st.subheader("Customer")
    a, b = st.columns(2)
    gender = a.selectbox("Gender", ["Female", "Male"])
    senior = b.selectbox("Senior citizen", YN)
    partner = a.selectbox("Has a partner", YN)
    dependents = b.selectbox("Has dependents", YN)

with st.container(border=True):
    st.subheader("Account and billing")
    a, b = st.columns(2)
    tenure = a.number_input("Months as a customer", 0, 100, 12)
    contract = b.selectbox("Contract", ["Month-to-month", "One year", "Two year"])
    monthly = a.number_input("Monthly charges", 0.0, 500.0, 70.0)
    total = b.number_input("Total charges (leave empty to estimate)", 0.0, value=None)
    paperless = a.selectbox("Paperless billing", YN)
    payment = b.selectbox("Payment method", [
        "Electronic check", "Mailed check",
        "Bank transfer (automatic)", "Credit card (automatic)"])

with st.container(border=True):
    st.subheader("Services")
    a, b = st.columns(2)
    phone = a.selectbox("Phone service", ["Yes", "No"])
    lines = b.selectbox("Multiple lines", YN) if phone == "Yes" else "No phone service"
    internet = st.selectbox("Internet service", ["Fiber optic", "DSL", "No"])
    extras = {
        "OnlineSecurity": "Online security", "OnlineBackup": "Online backup",
        "DeviceProtection": "Device protection", "TechSupport": "Tech support",
        "StreamingTV": "Streaming TV", "StreamingMovies": "Streaming movies"}
    chosen = {}
    cols = st.columns(2)
    for i, (key, label) in enumerate(extras.items()):
        if internet == "No":
            chosen[key] = "No internet service"
        else:
            chosen[key] = cols[i % 2].selectbox(label, YN)

if st.button("Check churn risk", type="primary", use_container_width=True):
    row = {
        "gender": gender, "SeniorCitizen": int(senior == "Yes"),
        "Partner": partner, "Dependents": dependents, "tenure": tenure,
        "PhoneService": phone, "MultipleLines": lines,
        "InternetService": internet, **chosen, "Contract": contract,
        "PaperlessBilling": paperless, "PaymentMethod": payment,
        "MonthlyCharges": monthly,
        "TotalCharges": total if total is not None else tenure * monthly}
    X = pd.DataFrame([row])[bundle["columns"]]
    risk = float(bundle["pipe"].predict_proba(X)[0, 1])

    with st.container(border=True):
        st.metric("Churn risk score", f"{risk:.0%}")
        st.progress(risk)
        if risk >= threshold:
            st.error("⚠️ At risk. Consider contacting this customer.")
        else:
            st.success("✅ Not flagged as at risk.")
        db("INSERT INTO history VALUES (?,?,?,?,?)", (
            now(), user, customer_id,
            round(risk * 100, 1),
            "At risk" if risk >= threshold else "Not flagged"))
        st.caption("This is an estimate from a demo model, not a certainty.")

    ideas = {"Move to a one-year contract": {"Contract": "One year"},
             "Move to a two-year contract": {"Contract": "Two year"},
             "Pay by automatic bank transfer": {"PaymentMethod": "Bank transfer (automatic)"}}
    if internet != "No":
        ideas["Add tech support"] = {"TechSupport": "Yes"}
        ideas["Add online security"] = {"OnlineSecurity": "Yes"}
    gains = []
    for label, change in ideas.items():
        alt = pd.DataFrame([{**row, **change}])[bundle["columns"]]
        new_risk = float(bundle["pipe"].predict_proba(alt)[0, 1])
        if risk - new_risk >= 0.01:
            gains.append((new_risk, label))
    if gains:
        st.subheader("💡 Options that lower the score")
        for new_risk, label in sorted(gains)[:3]:
            st.write(f"**{label}**: score {risk:.0%} → {new_risk:.0%}")
        st.caption("These show how the model reacts, not proof the change will keep the customer. "
                   "Monthly charges are held the same.")