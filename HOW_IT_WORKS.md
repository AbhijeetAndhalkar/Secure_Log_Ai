# How SecureLog AI Works

A simple, plain-English breakdown of the entire project, designed to help you understand the architecture and explain it confidently in interviews.

---

## 1. What This Project Does

SecureLog AI is a security tool that automatically reads through messy, complicated system log files to find hackers and automated bots. It acts like a digital security guard, scanning thousands of lines of text in seconds to spot IP addresses trying to break into a system. When it finds a threat, it assigns it a risk score from zero to ten based on how dangerous the activity looks. Finally, it displays all these findings on a clean, visual dashboard so the user can quickly see who is attacking them and what they are trying to do.

---

## 2. The Full Workflow (Start to Finish)

Here is exactly what happens when you upload a file on the dashboard:

1. **The Upload:** The user selects a `.log` or `.txt` file and clicks "Analyze Log File." The frontend dashboard sends this file to the backend server.
2. **The Receipt:** The backend server receives the file, saves a temporary copy on the hard drive, and passes it to the Parser.
3. **The Extraction:** The **Parser** reads the file line by line and uses pattern matching to pull out important pieces of information, like IP addresses, timestamps, and HTTP status codes.
4. **The Cleanup:** The **Normalizer** takes those extracted pieces and cleans them up. It verifies that the IP addresses are real, removes extra spaces, and labels specific actions (for example, marking a line as a "failed_login").
5. **The Detection:** The clean data is handed to the **Detectors**:
   - The Brute Force detector counts how many times each IP failed to log in.
   - The Suspicious IP detector counts the total number of requests and the percentage of errors for each IP.
6. **The Scoring:** Any IP address flagged by the detectors is sent to the **Risk Scorer**. The scorer calculates a mathematical score from 0.0 to 10.0 based on how extreme the numbers are, and assigns a label of Low, Medium, or High risk.
7. **The Storage:** The server takes all these scored threats and saves them securely into the SQLite database so a permanent record is kept.
8. **The Update:** The server tells the frontend dashboard that the analysis was successful. The dashboard automatically asks the server for the latest database records and updates its tables and stat cards to show the new threats.

---

## 3. The Files and What They Do

- **`main.py`**: The central brain of the server. It listens for uploaded files, orchestrates the entire step-by-step pipeline (parsing, detecting, scoring), and handles saving the final results to the database.
- **`database.py`**: The setup file for connecting the code to our database. It creates a connection "engine" so the rest of the application can safely save or read data.
- **`models.py`**: Defines the exact structure of our database tables. It lists out the columns for `SecurityEvent` (like IP address, score, and description) and `UploadSummary` (like how many lines were parsed).
- **`schemas.py`**: Acts as a strict bouncer for data entering or leaving our server. It ensures that when we send data back to the dashboard, it is formatted exactly how the dashboard expects it.
- **`parser/log_parser.py`**: The text extractor. It uses pattern matching (Regular Expressions) to search through raw, messy text and pull out specific items like timestamps, IP addresses, and HTTP status codes.
- **`parser/normalizer.py`**: The cleaner. It takes the raw pieces extracted by the log parser, ensures the IP addresses are valid numbers, cleans up extra spaces, and categorizes events cleanly (e.g., "server_error").
- **`detector/brute_force.py`**: The password-guessing detector. It looks at the clean data, tallies up how many times an IP address failed to log in, and flags the IP if it fails more than 5 times.
- **`detector/suspicious_ip.py`**: The bot detector. It counts the total number of requests an IP makes and how many of those resulted in errors. It flags IPs that send a massive amount of traffic or have an unusually high error rate.
- **`scorer/risk_scorer.py`**: The judge. It looks at the flagged IPs from the detectors and assigns a specific mathematical score (0.0 to 10.0) based on how bad the attack was, then labels it Low, Medium, or High risk.
- **`routers/events.py`**: The data provider. It contains the specific web addresses (endpoints) that the dashboard calls when it wants to download the list of past events or the summary statistics to display on the screen.
- **`static/index.html`**: The visual frontend. It contains all the structure (HTML), styling (CSS), and logic (JavaScript) to show the dashboard, handle the file uploads, and dynamically display the tables and charts.

---

## 4. The Technologies Used and Why

- **FastAPI (Backend Framework)**: A modern Python framework used to build the server. Chosen because it is extremely fast, requires very little boilerplate code, and automatically generates interactive documentation for the web addresses it creates.
- **SQLAlchemy (Database Tool)**: An Object-Relational Mapper (ORM). It allows us to talk to our database using normal Python code (like objects and classes) instead of writing raw SQL strings. Chosen because it is secure, prevents SQL injection attacks, and makes the code much easier to read.
- **Pydantic (Data Validation)**: A data validation library. It is used to define what shape our data should be (e.g., forcing a field to be an integer). Chosen because it catches bad data instantly before it crashes the app.
- **SQLite (Database)**: A lightweight, file-based database. It stores all our records in a single file on the computer. Chosen because it requires absolutely zero installation or complex setup, making the project perfectly portable and easy to run anywhere.
- **Uvicorn (Web Server)**: A lightning-fast web server that actually runs the FastAPI application and listens for incoming internet traffic. Chosen because it is the standard, highest-performing server recommended for FastAPI.
- **Vanilla HTML/CSS/JS (Frontend)**: The standard languages of the web used to build the user interface. Chosen over complex frameworks like React to keep the project simple, lightweight, and contained in a single file without needing extra build tools like Node.js.

---

## 5. How the Detection Logic Works

- **Brute Force Detection**: The system keeps a running dictionary (a tally) of every time a specific IP address has a failed login attempt. Once an IP crosses a hardcoded limit (like 5 failed attempts), the detector flags it. The logic is simple: normal humans might forget their password twice, but a computer trying 20 times is definitely an automated attack.
- **Suspicious IP Detection**: The system watches the overall volume of traffic from each IP. If an IP asks for 500 different web pages, it is flagged for high volume (likely a bot scraping data). If an IP asks for 50 pages and 40 of them return "Page Not Found" errors, it is flagged for a high error rate (likely a hacker guessing secret URLs).
- **Risk Scoring**: The scorer looks at the raw numbers provided by the detectors. If an IP failed to log in 6 times, it gets a medium score like 4.5. If it failed 100 times, the math scales the score up to a maximum of 10.0. The scorer then applies a label based on the number: `0.0` to `3.9` is "Low", `4.0` to `6.9` is "Medium", and `7.0` to `10.0` is "High".

---

## 6. How All the Pieces Connect

```text
[ Uploaded Log File ] 
         │
         ▼
[ main.py (Receives File) ]
         │
         ▼
[ parser/log_parser.py ] ---> Extracts IPs, dates, status codes via Regex
         │
         ▼
[ parser/normalizer.py ] ---> Cleans data, drops broken lines
         │
         ├──► [ detector/brute_force.py ] ---> Counts failed logins
         │
         └──► [ detector/suspicious_ip.py ] -> Counts high volume / errors
                   │
                   ▼
          [ scorer/risk_scorer.py ] ---> Assigns 0.0-10.0 score & Risk Label
                   │
                   ▼
[ database.py / models.py ] ---> Saves everything securely into SQLite
                   │
                   ▼
[ static/index.html ] ---> Fetches data via routers/events.py and updates the UI
```

---

## 7. Likely Interview Questions and Answers

**1. What exactly does this project do?**
"It's an automated security tool that reads through server log files to find malicious behavior like brute force password attacks or automated bots. It calculates a risk score for every threat it finds and displays them on a visual web dashboard."

**2. Why did you use FastAPI instead of Flask or Django?**
"I chose FastAPI because it's significantly faster than Flask, requires less boilerplate code, and natively supports modern Python features like asynchronous programming. It also automatically generates interactive API documentation which makes testing incredibly easy."

**3. How does your brute force detection actually work?**
"First, the parser uses regular expressions to look for keywords like 'failed' or 'unauthorized' in the text. The detector then uses a Python dictionary to keep a running count of how many times each IP address triggered those keywords. If an IP crosses a threshold of 5 failures, it gets flagged."

**4. What does SQLAlchemy do in your project?**
"SQLAlchemy is an Object-Relational Mapper (ORM). It translates Python classes into database tables. It lets me save and search for security events using standard Python code instead of writing raw SQL strings, which prevents SQL injection vulnerabilities and keeps the code clean."

**5. Why did you use SQLite for the database instead of PostgreSQL or MySQL?**
"I wanted this project to be highly portable and easy to demonstrate. SQLite stores the entire database in a single file on the hard drive, meaning anyone can download my project and run it immediately without needing to install or configure a separate, heavy database server."

**6. What happens if a log line is completely broken or malformed?**
"The parser uses regular expressions to try and extract data. If a line is completely broken and doesn't contain a valid IP address, the normalizer simply ignores and discards that line. This ensures bad data doesn't crash the detection logic downstream."

**7. How do you calculate the 0 to 10 risk score?**
"The risk scorer uses a mathematical formula that scales based on severity. For example, any brute force attack starts at a base score of 4.0. The score then increases linearly based on how many failed attempts occurred, capping out at a maximum of 10.0 for extreme attacks."

**8. What is an API endpoint, and how did you use them here?**
"An API endpoint is just a specific web URL that an application uses to communicate. In my project, when the frontend dashboard needs data, it sends a network request to the `/api/events` endpoint, and the backend responds with a JSON list of all the security events from the database."

**9. Why did you split the parser and the normalizer into two different files?**
"I wanted to follow the principle of 'Single Responsibility'. The parser's only job is to extract raw text using regular expressions. The normalizer's only job is to clean, validate, and categorize that extracted text. Splitting them makes the code much easier to test, debug, and maintain."

**10. How did you build the frontend dashboard?**
"I built it using plain HTML, CSS, and Vanilla JavaScript. I decided not to use a complex framework like React because the dashboard's needs were straightforward: it just uploads a file via a `fetch` request, retrieves JSON data from the backend, and injects that data into an HTML table dynamically."
