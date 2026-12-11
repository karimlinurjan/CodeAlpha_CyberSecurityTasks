# Task 3: Secure Coding Review

This is my secure coding review for the CodeAlpha Cybersecurity Internship. I took a small Flask web app (`vulnerable_app.py`) that has security problems, found them with the Bandit tool and by reading the code, and then wrote a fixed version (`secure_app.py`).

## What I used

- Python 3.13 and Flask
- Bandit (a tool that scans Python code for security problems)
- Manual code review

## Problems I found

### 1. OS Command Injection (High)

- **Where:** `vulnerable_app.py`, line 33. Bandit: B602.
- **Problem:** The `/ping` page takes the `host` value from the user and puts it into a shell command with `shell=True`. A user can add their own command, for example `8.8.8.8; whoami`, and the server will run it.
- **Fix:** I check the host with a strict pattern (only letters, digits, dots and dashes, and it must start and end with a letter or digit). I also use `shell=False` with a list of arguments, a 5-second timeout, and the right ping option for the system (`-n` for Windows, `-c` for Linux).

### 2. Debug mode and all interfaces (High and Medium)

- **Where:** `vulnerable_app.py`, line 39. Bandit: B201 (High) and B104 (Medium).
- **Problem:** `debug=True` shows detailed errors and opens the Werkzeug debugger, which can let an attacker run code. `host='0.0.0.0'` makes the app open to the whole network.
- **Fix:** `debug=False` and `host='127.0.0.1'`, so the app is reachable only from my own computer.

### 3. SQL Injection and plain text passwords (Medium)

- **Where:** `vulnerable_app.py`, line 20. Bandit: B608.
- **Problem:** The username and password are put straight into the SQL query. An input like `' OR '1'='1` can let someone log in without a password. Passwords are also stored and compared as plain text.
- **Fix:** I use a parameterized query with `?`, so input is always treated as data and not as SQL. I check passwords with `check_password_hash()`, so the database must store hashes in a column called `password_hash`. I also close the database connection after the query.

### 4. Hardcoded secret key (Low)

- **Where:** `vulnerable_app.py`, line 8. Bandit: B105.
- **Problem:** The `SECRET_KEY` is written in the code. Anyone who sees the code can see the key.
- **Fix:** The key is read from the environment variable `FLASK_SECRET_KEY`. If it is not set, the app does not start.

## Bandit results

### Before the fix (`vulnerable_app.py`)

Command: `bandit -r vulnerable_app.py`

Result: 6 issues (2 High, 2 Medium, 2 Low).

![Bandit scan of the vulnerable app, part 1](bandit_vulnerable1.png)

![Bandit scan of the vulnerable app, part 2](bandit_vulnerable2.png)

### After the fix (`secure_app.py`)

Command: `bandit -r secure_app.py`

Result: 3 issues (0 High, 0 Medium, 3 Low).

![Bandit scan of the secure app](bandit_secure.png)

All High and Medium issues are gone. Three Low warnings are left: B404 (the `subprocess` import), B603 and B607 (running `ping` with `subprocess`). I checked them by hand. They are acceptable here because the input is checked with a strict pattern, `shell=False` is used, and the command is passed as a list.

## The fixed app is running

The fixed app starts with debug mode off and listens only on 127.0.0.1. The red warning is the normal message from Flask's built-in development server.

![Secure app running](flask_running.png)

## How to run the secure version

1. Install Flask: `pip install flask`
2. Set the secret key.
   - Windows CMD: `set FLASK_SECRET_KEY=any_long_random_text`
   - Linux or macOS: `export FLASK_SECRET_KEY=any_long_random_text`
3. Start the app: `python secure_app.py`
4. Open `http://127.0.0.1:5000/ping?host=127.0.0.1`

If you try `host=8.8.8.8;whoami`, the app answers `Invalid host format`.

## What I learned

- Never put user input directly into SQL or into a shell command.
- Use parameterized queries and `shell=False`.
- Store password hashes, not passwords.
- Do not keep secrets in the code.
- Do not use debug mode outside of development.
- A scanner like Bandit finds many problems fast, but I still need to read the code myself.

## Limits

- I did not create a real `users.db`, so I scanned the `/login` code with Bandit but did not run a full login test.
- Flask's built-in server is only for development. A real project should use a server like Gunicorn or Waitress.
- Bandit is a static tool. It does not find every possible problem.

## Warning

`vulnerable_app.py` has security holes on purpose. Do not run it on a public network or on a real server.

## Files

- `vulnerable_app.py`: original app with the problems
- `secure_app.py`: fixed version
- `bandit_vulnerable1.png`, `bandit_vulnerable2.png`: Bandit scan before the fix
- `bandit_secure.png`: Bandit scan after the fix
- `flask_running.png`: the fixed app running