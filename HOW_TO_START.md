# 🚀 HOW TO START SecureLog AI

A simple, step-by-step guide to get the project running on your machine.

---

## ✅ Before You Start — Requirements

Make sure you have these installed:

| Requirement | How to check | Download |
|------------|-------------|----------|
| **Python 3.10+** | Open terminal → type `python --version` | https://python.org/downloads |
| **pip** (comes with Python) | type `pip --version` | Comes with Python |

> ⚠️ If `python` doesn't work, try `python3`. On Windows, make sure Python is added to PATH during installation.

---

## 📦 Step 1 — Navigate to the Project Folder

Open a terminal (PowerShell, CMD, or VS Code terminal) and go to the project folder:

```powershell
cd d:\Projects\Secure_Log_AI
```

---

## 🐍 Step 2 — Create a Virtual Environment

A virtual environment keeps the project's packages separate from your system Python.
You only need to do this **once**.

```powershell
python -m venv venv
```

You'll see a new `venv/` folder appear in the project. That's correct.

> ✅ If the `venv/` folder already exists, skip this step.

---

## ⚡ Step 3 — Activate the Virtual Environment

**Windows (PowerShell):**
```powershell
venv\Scripts\activate
```

**Windows (Command Prompt / CMD):**
```cmd
venv\Scripts\activate.bat
```

**Mac / Linux:**
```bash
source venv/bin/activate
```

✅ You'll know it worked when you see `(venv)` at the start of your terminal line:
```
(venv) PS D:\Projects\Secure_Log_AI>
```

> ⚠️ You must activate the venv **every time** you open a new terminal to work on this project.

---

## 📥 Step 4 — Install Dependencies

Install all required Python packages (only needs to be done **once**, or after updating `requirements.txt`):

```powershell
pip install -r requirements.txt
```

You'll see a bunch of packages downloading and installing. Wait for it to finish.

✅ You should see `Successfully installed ...` at the end.

---

## ▶️ Step 5 — Start the Server

```powershell
python main.py
```

✅ You should see:
```
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
INFO:     Application startup complete.
```

The server is now running! **Keep this terminal open** — closing it stops the server.

> 💡 The database file `securelog.db` is created automatically the first time you start the server.

---

## 🌐 Step 6 — Open the Dashboard

Open your web browser and go to:

```
http://localhost:8000
```

You should see the **SecureLog AI dashboard** — dark theme, stat cards, upload zone.

---

## 🧪 Step 7 — Test with the Sample Log File

1. On the dashboard, click the upload zone (or drag a file onto it)
2. Select `sample_attack.log` from the project folder
3. Click **"Analyze Log File"**
4. Watch the events table and stat cards populate with detected threats!

---

## 🛑 How to Stop the Server

Go back to the terminal where the server is running and press:

```
Ctrl + C
```

The server will shut down.

---

## 🔄 Starting Again (Next Time)

Every time you want to run the project again, just do Steps 1, 3, and 5:

```powershell
# 1. Go to the folder
cd d:\Projects\Secure_Log_AI

# 2. Activate the virtual environment
venv\Scripts\activate

# 3. Start the server
python main.py
```

Then open `http://localhost:8000` in your browser. That's it!

---

## 🌐 Useful URLs (while server is running)

| URL | What you see |
|-----|-------------|
| `http://localhost:8000` | The dashboard |
| `http://localhost:8000/docs` | Interactive API docs (try all endpoints!) |
| `http://localhost:8000/health` | Quick server health check |
| `http://localhost:8000/api/events` | Raw JSON of all security events |
| `http://localhost:8000/api/stats` | Raw JSON of global stats |

---

## ❗ Common Problems & Fixes

### ❌ `python` is not recognized
**Fix:** Use `python3` instead, or reinstall Python and tick "Add to PATH" during setup.

---

### ❌ `venv\Scripts\activate` gives an error about execution policy
**Fix:** Run this once in PowerShell as Administrator:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```
Then try activating again.

---

### ❌ `pip install` fails
**Fix:** Make sure the venv is activated (you should see `(venv)` in the terminal), then try again.

---

### ❌ Port 8000 is already in use
**Fix:** Either stop whatever is using port 8000, or start on a different port:
```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8001 --reload
```
Then visit `http://127.0.0.1:8001` instead.

---

### ❌ Dashboard shows "Server Offline" (red dot)
**Fix:** The server isn't running. Go back and do Step 5.

---

### ❌ Upload fails with "unsupported file type"
**Fix:** Only `.log` and `.txt` files are accepted. Rename your file if needed.

---

## 📁 What gets created automatically

When you run the project, these are created automatically — you don't need to create them:

| File/Folder | Created when |
|-------------|-------------|
| `securelog.db` | First time the server starts |
| `uploads/` folder | First time you upload a file |
| `venv/` folder | When you run `python -m venv venv` |

---

*Having trouble? Check that the `(venv)` prefix is visible in your terminal before running any commands.*
