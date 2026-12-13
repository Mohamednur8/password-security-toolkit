"""
Simple tests for the Password Security Toolkit.
Run with:  python test_main.py
"""

import os
from main import check_strength, generate_password, hash_password, strength_label


def test_common_password_scores_zero():
    score, tips = check_strength("password")
    assert score == 0


def test_weak_password():
    score, tips = check_strength("abc")
    assert strength_label(score) == "Weak"


def test_strong_password():
    score, tips = check_strength("Sunny-Day-2026!")
    assert score == 5
    assert tips == []


def test_generated_password_is_strong():
    for _ in range(50):
        password = generate_password(14)
        assert len(password) == 14
        assert check_strength(password)[0] == 5


def test_short_length_becomes_8():
    assert len(generate_password(4)) == 8


def test_same_password_different_salt_gives_different_hash():
    hash1 = hash_password("Secret123!", os.urandom(16))
    hash2 = hash_password("Secret123!", os.urandom(16))
    assert hash1 != hash2


def test_same_password_same_salt_gives_same_hash():
    salt = os.urandom(16)
    assert hash_password("Secret123!", salt) == hash_password("Secret123!", salt)


if __name__ == "__main__":
    tests = [value for name, value in list(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print("PASSED", test.__name__)
    print(f"\nAll {len(tests)} tests passed.")
