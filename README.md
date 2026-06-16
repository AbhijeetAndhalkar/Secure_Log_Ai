# 🛡️ SecureLog AI — Security Log Analyzer

> Upload a server log file → Get a full security threat report in seconds.

---

## 🤔 What is this project?

**SecureLog AI** is a web application that reads your server's log files and automatically detects security threats hiding inside them.

Every web server generates log files — long text files filled with thousands of lines like:

```
192.168.1.55 - - [10/Jun/2024:08:01:12] "POST /login" 401
192.168.1.55 - - [10/Jun/2024:08:01:15] "POST /login" 401
192.168.1.55 - - [10/Jun/2024:08:01:20] "POST /login" 401
...repeated 30 more times
```

A human reading this would take hours to spot that `192.168.1.55` is trying to break in. **SecureLog AI does it in under a second.**

---

## 🎯 What does it actually do?

1. **You upload a `.log` or `.txt` file** via a drag-and-drop web interface
2. **The app reads every line** and extracts: IP address, timestamp, status code, and message
3. **Two detectors scan the data:**
   - 🔐 **Brute Force Detector** — finds IPs that failed to log in too many times
   - 🌐 **Suspicious IP Detector** — finds IPs making unusually high numbers of requests or causing lots of errors
4. **Each threat gets a risk score** from 0 to 10, and a label: `Low`, `Medium`, or `High`
5. **Everything is saved** to a database and displayed on a live dashboard

---

## 🔍 What threats does it detect?

| Threat | What it means | Example |
|--------|--------------|---------|
| **Brute Force Attack** | Someone is trying many passwords to break into your server | An IP fails login 30 times in a row |
| **Suspicious IP** | An IP is making an abnormally high number of requests | A bot scraping 500+ pages |
| **High Error Rate** | An IP is getting lots of errors (404/403) — likely probing for weaknesses | Someone scanning for `/admin`, `/.env`, `/backup.zip` |

---

## 📊 Risk Scoring System

Every detected threat gets a numeric score and a color-coded label:

| Score | Label | Color | What it means |
|-------|-------|-------|---------------|
| 0.0 – 3.9 | **Low** | 🟢 Green | Minor activity, worth noting |
| 4.0 – 6.9 | **Medium** | 🟡 Yellow | Suspicious, investigate soon |
| 7.0 – 10.0 | **High** | 🔴 Red | Serious threat, act immediately |

The score increases with severity — 50 failed logins scores higher than 6 failed logins.

---

## 🖥️ The Dashboard

When you visit `http://localhost:8000` you see:

```
┌─────────────────────────────────────────────────────────────────┐
│  🛡️ SecureLog AI                          ● System Online       │
├──────────┬──────────┬──────────┬──────────┬────────────────────┤
│  Total   │  🔴 High │ 🟡 Medium│  🟢 Low  │  📁 Uploads        │
│  Events  │   Risk   │   Risk   │   Risk   │   Analyzed         │
│    12    │    3     │    6     │    3     │     2              │
├──────────┴──────────┴──────────┴──────────┴────────────────────┤
│                                                                 │
│  ┌─ Upload Log File ──────┐   ┌─ Security Events ────────────┐ │
│  │                        │   │  [All][High][Medium][Low]    │ │
│  │   📂 Drop file here    │   │                              │ │
│  │                        │   │  IP          Type   Risk     │ │
│  │   [Analyze Log File]   │   │  192.168.1.55 Brute  🔴High  │ │
│  │                        │   │  172.16.0.9  Susp   🟡Med   │ │
│  └────────────────────────┘   └──────────────────────────────┘ │
│                                                                 │
│  ┌─ Upload History ───────────────────────────────────────────┐ │
│  │  auth.log        1,247 lines    3H  2M  1L                 │ │
│  └────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🧠 How does it work? (The Pipeline)

When you upload a file, here's what happens step by step:

```
Your .log file
     │
     ▼
① PARSER — reads each line, extracts IP, timestamp, status code
     │
     ▼
② NORMALIZER — validates extracted data (real IPs? valid codes?)
     │
     ├──────────────────────────────────┐
     ▼                                  ▼
③ BRUTE FORCE DETECTOR         ④ SUSPICIOUS IP DETECTOR
  "Who failed login > 5 times?"   "Who made 100+ requests?"
                                   "Who has 60%+ error rate?"
     │                                  │
     └──────────────┬───────────────────┘
                    ▼
          ⑤ RISK SCORER
             Assigns 0–10 score
             Labels: Low / Medium / High
                    │
                    ▼
          ⑥ DATABASE (SQLite)
             Saves all events + summary
                    │
                    ▼
          ⑦ DASHBOARD
             You see the results!
```

---

## 🔧 Technologies Used

### Backend (the brain of the app)

| Technology | What it is | Why we use it |
|-----------|-----------|---------------|
| **Python** | Programming language | Easy to read, great for text processing |
| **FastAPI** | Web framework | Handles HTTP requests, super fast, auto-generates API docs |
| **SQLAlchemy** | Database toolkit | Lets us write Python code instead of raw SQL |
| **SQLite** | Database | A simple file-based database, no server needed |
| **Pydantic** | Data validation | Checks that data has the right shape before using it |
| **Uvicorn** | Web server | Runs the FastAPI app and serves requests |
| **Regex** | Pattern matching | Extracts IPs, timestamps, and status codes from log lines |

### Frontend (the face of the app)

| Technology | What it is | Why we use it |
|-----------|-----------|---------------|
| **HTML** | Page structure | Defines what's on the page |
| **CSS** | Styling | Makes it look good (dark theme, glassmorphism, animations) |
| **JavaScript** | Interactivity | Calls the API, updates the dashboard, handles file upload |
| **Google Fonts** | Typography | Clean, modern font (Inter + JetBrains Mono) |

> ⚡ **No React, no Vue, no Angular** — just plain HTML/CSS/JS. Simple and fast.

### No external AI APIs needed
The detection is done entirely with Python logic — counting, filtering, and math. No Groq, no OpenAI, no subscription required.

---

## 📁 Project File Structure

```
Secure_Log_AI/
│
├── 🌐 main.py              → The entry point. Starts the server, handles file upload
├── 🗄️ database.py          → Connects to SQLite database
├── 📋 models.py            → Defines database tables (SecurityEvent, UploadSummary)
├── 📐 schemas.py           → Defines API request/response shapes
│
├── 📂 parser/
│   ├── log_parser.py       → Reads log file line by line, extracts data with regex
│   └── normalizer.py       → Validates extracted data, removes bad entries
│
├── 📂 detector/
│   ├── brute_force.py      → Counts failed logins per IP, flags above threshold
│   └── suspicious_ip.py    → Flags IPs with high request volume or error rate
│
├── 📂 scorer/
│   └── risk_scorer.py      → Assigns numeric score + Low/Medium/High label
│
├── 📂 routers/
│   └── events.py           → API routes: GET /events, GET /summary, GET /stats
│
├── 📂 static/
│   └── index.html          → The entire frontend dashboard (one file!)
│
├── 📄 requirements.txt     → List of Python packages needed
├── 🔒 .env                 → Your private settings (not committed to Git)
├── 📝 .env.example         → Template showing what settings are needed
├── 🚫 .gitignore           → Tells Git what files to ignore
└── 🧪 sample_attack.log    → A test log file with fake attacks to try out
```

---

## 🌐 API Endpoints

The app exposes these API routes you can also call directly:

| Method | URL | What it does |
|--------|-----|-------------|
| `POST` | `/upload` | Upload a log file, runs full analysis |
| `GET` | `/api/events` | Get all detected security events |
| `GET` | `/api/events/High` | Get only High risk events |
| `GET` | `/api/events/Medium` | Get only Medium risk events |
| `GET` | `/api/events/Low` | Get only Low risk events |
| `GET` | `/api/summary` | Get per-upload summaries |
| `GET` | `/api/stats` | Get total counts (for dashboard cards) |
| `GET` | `/health` | Check if server is running |
| `GET` | `/` | Opens the dashboard |
| `GET` | `/docs` | Interactive API documentation (auto-generated!) |

---

## ⚙️ Configuration (`.env` file)

You can tune the detection sensitivity in your `.env` file:

```env
# How many failed logins before an IP gets flagged?
BRUTE_FORCE_THRESHOLD=5       # default: flag after 5 failures

# How many requests before an IP is considered suspicious?
SUSPICIOUS_REQUEST_THRESHOLD=100   # default: flag after 100 requests

# What error rate (%) triggers the suspicious IP detector?
ERROR_RATE_THRESHOLD=0.6      # default: flag if 60%+ requests fail
```

---

## 🧪 Included Test File

`sample_attack.log` is included so you can test the app immediately.

It contains realistic fake log entries featuring:
- `192.168.1.55` → 30+ SSH brute-force attempts (**High risk**)
- `10.0.0.42` → 8 failed login attempts (**Medium risk**)
- `172.16.0.9` → Directory scanner with 80%+ error rate (**Medium risk**)
- `203.0.113.77` → High-volume web scraper with 105+ requests (**Medium risk**)
- `10.10.5.200` → Normal legitimate user (not flagged)

---

## 🔒 What gets stored in the database?

Two tables are created automatically in `securelog.db`:

**`security_events`** — one row per threat detected:
- Which IP, what type of attack, risk score, risk label, description, timestamp

**`upload_summaries`** — one row per uploaded file:
- Filename, how many lines were parsed, how many threats found, breakdown by risk level

---

## 📌 Limitations & Notes

- ✅ Works with Apache, Nginx, and syslog (`auth.log`) formats
- ✅ Handles mixed log formats in the same file
- ⚠️ Lines without a detectable IP address are skipped (detectors need an IP to work)
- ⚠️ This tool detects threats — it does **not** automatically block IPs
- ⚠️ SQLite is fine for development; switch to PostgreSQL for large-scale production

---

## 📄 License

This project is for educational and personal use.

---

*Built with Python, FastAPI, SQLite, and plain HTML/CSS/JS — no cloud, no AI API, no nonsense.*
