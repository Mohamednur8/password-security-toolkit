"""
Password Security Toolkit
-------------------------
A menu-driven program that:
  1. Checks how strong a password is and gives tips to improve it
  2. Generates strong random passwords
  3. Lets users register and log in, storing passwords safely as salted hashes
"""

import hashlib   # for hashing passwords
import json      # for saving user accounts to a file
import os        # for checking if the file exists and making random salts
import secrets   # for secure random choices (safer than the random module)
import string    # gives us ready-made lists of letters, digits and symbols
from getpass import getpass  # hides the password while the user types it

USERS_FILE = "users.json"
MAX_LOGIN_ATTEMPTS = 3

# Passwords that are so common they should never be allowed
COMMON_PASSWORDS = [
    "password", "123456", "12345678", "qwerty", "abc123",
    "password1", "111111", "letmein", "welcome", "iloveyou",
]


# ---------------------------------------------------------------
# Password strength checker
# ---------------------------------------------------------------

def check_strength(password):
    """Give the password a score out of 5 and a list of tips to improve it."""
    score = 0
    tips = []

    if password.lower() in COMMON_PASSWORDS:
        return 0, ["This is one of the most common passwords. Never use it."]

    if len(password) >= 8:
        score += 1
    else:
        tips.append("Use at least 8 characters.")

    if len(password) >= 12:
        score += 1
    else:
        tips.append("12 or more characters is even better.")

    has_upper = any(char.isupper() for char in password)
    has_lower = any(char.islower() for char in password)
    if has_upper and has_lower:
        score += 1
    else:
        tips.append("Mix uppercase and lowercase letters.")

    if any(char.isdigit() for char in password):
        score += 1
    else:
        tips.append("Add at least one number.")

    if any(char in string.punctuation for char in password):
        score += 1
    else:
        tips.append("Add a symbol such as ! ? # or @.")

    return score, tips


def strength_label(score):
    """Turn a score into a word."""
    if score <= 2:
        return "Weak"
    elif score <= 3:
        return "Medium"
    else:
        return "Strong"


# ---------------------------------------------------------------
# Password generator
# ---------------------------------------------------------------

def generate_password(length=14):
    """Make a random password that always has every type of character."""
    if length < 8:
        length = 8

    # Start with one of each type so the password always passes the checks
    password = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation),
    ]

    # Fill the rest with any character
    all_characters = string.ascii_letters + string.digits + string.punctuation
    while len(password) < length:
        password.append(secrets.choice(all_characters))

    # Shuffle so the first four characters are not predictable
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


# ---------------------------------------------------------------
# Hashing - how passwords are stored safely
# ---------------------------------------------------------------

def hash_password(password, salt):
    """
    Turn a password into a hash.
    The salt is random data added to each password, so two users with
    the same password still get different hashes.
    """
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return hashed.hex()


def load_users():
    """Read the saved accounts from the file (or start empty)."""
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r") as file:
        return json.load(file)


def save_users(users):
    """Write all accounts back to the file."""
    with open(USERS_FILE, "w") as file:
        json.dump(users, file, indent=4)


# ---------------------------------------------------------------
# Register and log in
# ---------------------------------------------------------------

def register():
    users = load_users()
    username = input("Choose a username: ").strip().lower()

    if username == "":
        print("Username cannot be empty.")
        return
    if username in users:
        print("That username is already taken.")
        return

    password = getpass("Choose a password (hidden): ")
    score, tips = check_strength(password)
    if score < 3:
        print(f"Password is {strength_label(score)}. Please make it stronger:")
        for tip in tips:
            print(" -", tip)
        return

    if getpass("Confirm password (hidden): ") != password:
        print("Passwords do not match.")
        return

    salt = os.urandom(16)
    users[username] = {
        "salt": salt.hex(),
        "hash": hash_password(password, salt),
    }
    save_users(users)
    print(f"Account created for '{username}'. Your password was stored as a hash, not as text.")


def login():
    users = load_users()
    username = input("Username: ").strip().lower()

    for attempt in range(1, MAX_LOGIN_ATTEMPTS + 1):
        password = getpass("Password (hidden): ")

        if username in users:
            salt = bytes.fromhex(users[username]["salt"])
            if hash_password(password, salt) == users[username]["hash"]:
                print(f"Login successful. Welcome, {username}!")
                return True

        # Same message whether the username or password is wrong,
        # so an attacker cannot tell which usernames exist
        remaining = MAX_LOGIN_ATTEMPTS - attempt
        print(f"Incorrect username or password. Attempts left: {remaining}")

    print("Too many failed attempts. Login locked.")
    return False


# ---------------------------------------------------------------
# Menu
# ---------------------------------------------------------------

def show_menu():
    print("\n" + "=" * 34)
    print("     PASSWORD SECURITY TOOLKIT")
    print("=" * 34)
    print("1. Check password strength")
    print("2. Generate a strong password")
    print("3. Register an account")
    print("4. Log in")
    print("5. Exit")
    return input("Choose an option (1-5): ").strip()


def main():
    while True:
        choice = show_menu()

        if choice == "1":
            password = getpass("Enter a password to check (hidden): ")
            score, tips = check_strength(password)
            print(f"Strength: {strength_label(score)} ({score}/5)")
            for tip in tips:
                print(" -", tip)

        elif choice == "2":
            length = input("How many characters? (press Enter for 14): ").strip()
            if length.isdigit():
                password = generate_password(int(length))
            else:
                password = generate_password()
            print("Your new password:", password)

        elif choice == "3":
            register()

        elif choice == "4":
            login()

        elif choice == "5":
            print("Goodbye!")
            break

        else:
            print("Please choose a number from 1 to 5.")


if __name__ == "__main__":
    main()
