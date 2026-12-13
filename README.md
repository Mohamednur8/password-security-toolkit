# Password Security Toolkit

## Overview

A menu-driven Python program that helps people use better passwords. It checks how strong a password is, generates secure random passwords, and lets users register and log in **without ever storing passwords as plain text**.

I built this after my [Tournament Management System](https://github.com/Mohamednur8/scoring-system-project), where passwords were stored as plain text. This project fixes that by using salted password hashing, which is how real websites keep passwords safe.

![Password Security Toolkit running in the terminal](screenshot.png)

## Features

### 🔍 Password Strength Checker
* Scores a password out of 5 (Weak / Medium / Strong)
* Checks length, uppercase and lowercase letters, numbers and symbols
* Blocks very common passwords like `password` and `123456`
* Gives tips on how to make the password stronger

### 🎲 Password Generator
* Creates random passwords of any length (minimum 8)
* Always includes uppercase, lowercase, a number and a symbol
* Uses Python's `secrets` module, which is designed for security

### 🔐 Secure Register and Login
* Passwords are hidden while you type them
* New accounts must use a password of at least Medium strength
* Passwords are stored as **salted hashes** (PBKDF2-SHA256), never as text
* Login locks after 3 failed attempts
* The same error is shown for a wrong username or a wrong password, so attackers can't find out which usernames exist

## How Passwords Are Stored

When you register, the program:

1. Creates a random **salt** (random data unique to each user)
2. Combines the salt with your password and runs it through a **hash function** 100,000 times
3. Saves only the salt and the hash in `users.json`

When you log in, it repeats the same steps with the password you typed and checks whether the hashes match. The real password is never saved, so even if someone steals `users.json` they cannot read the passwords.

## How to Run

You need **Python 3**. No extra libraries are needed. Everything used comes with Python.

1. Clone the repository:

   ```bash
   git clone https://github.com/Mohamednur8/password-security-toolkit.git
   cd password-security-toolkit
   ```

2. Start the program:

   ```bash
   python main.py
   ```

   (On macOS or Linux you may need `python3 main.py`.)

3. Choose an option from the menu (1-5).

## Running the Tests

The project includes tests that check the strength checker, the generator and the hashing:

```bash
python test_main.py
```

## Technologies Used

* **Python**
* `hashlib` for password hashing
* `secrets` for secure random generation
* `json` for saving accounts to a file
* `getpass` for hiding password input
* Functions, loops, lists, dictionaries and file handling

## Skills Demonstrated

* Cybersecurity basics: hashing, salting, brute-force protection
* Python programming
* Input validation
* File handling with JSON
* Writing tests
* Designing a menu-driven application

## Future Improvements

* Check passwords against a large list of leaked passwords
* Let users change or reset their password
* Add a time delay after failed logins
* Add a graphical interface
