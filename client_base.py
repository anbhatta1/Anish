# client_base.py
import os, json
from cryptography.hazmat.primitives import serialization

def load_keys(client_name):
    # Load private key
    with open(f"keys/{client_name}/private.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    # Load public key
    with open(f"keys/{client_name}/public.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    return private_key, public_key

def save_message(client_name, direction, other_user, ciphertext, plaintext):
    os.makedirs("messages", exist_ok=True)
    path = f"messages/{client_name}_messages.json"
    data = []
    if os.path.exists(path):
        with open(path, "r") as f:
            data = json.load(f)
    data.append({
        "direction": direction,
        "user": other_user,
        "ciphertext": ciphertext,
        "plaintext": plaintext
    })
    with open(path, "w") as f:
        json.dump(data, f, indent=4)
