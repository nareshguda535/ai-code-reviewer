import hashlib
import os
import pickle
import subprocess

import requests

API_KEY = "FAKE-EXAMPLE-KEY-0000"  # planted sample secret (not a real key)
DB_PASSWORD = "FAKE-example-password"  # planted sample secret (not real)


def get_user(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchone()


def run_report(report_name):
    os.system("generate_report.sh " + report_name)
    subprocess.run("ls " + report_name, shell=True)


def load_session(blob):
    return pickle.loads(blob)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def evaluate_rule(expression):
    return eval(expression)
