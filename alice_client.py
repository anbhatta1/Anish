import socket, json, threading, os, base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from client_base import load_keys, save_message

HOST = "127.0.0.1"
PORT = 5000
username = "alice"
receiver = "bob"

private_key, public_key = load_keys(username)
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect((HOST, PORT))

# Register with server
client.send(json.dumps({
    "type": "REGISTER",
    "username": username,
    "public_key": public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
}).encode())

# Load Bob's public key
with open("keys/bob/public.pem", "rb") as f:
    bob_pub = serialization.load_pem_public_key(f.read())

# Generate AES session key
aes_key = AESGCM.generate_key(bit_length=128)
aesgcm = AESGCM(aes_key)

# Encrypt AES key with Bob's public key
encrypted_key = bob_pub.encrypt(
    aes_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                 algorithm=hashes.SHA256(),
                 label=None)
)

# Send encrypted session key to Bob
client.send(json.dumps({
    "type": "KEY_EXCHANGE",
    "from": username,
    "to": receiver,
    "encrypted_key": base64.b64encode(encrypted_key).decode()
}).encode())

# Listening thread
def listen():
    while True:
        try:
            data = client.recv(4096)
            if data:
                msg = json.loads(data.decode())
                if msg["type"] == "MESSAGE" and msg["to"] == username:
                    print(f"\nEncrypted: {msg['ciphertext']}")
                    nonce = base64.b64decode(msg['nonce'])
                    ct = base64.b64decode(msg['ciphertext'])
                    plaintext = aesgcm.decrypt(nonce, ct, None).decode()
                    print(f"Decrypted: {plaintext}")
                    save_message(username, "received", msg["from"], msg['ciphertext'], plaintext)
        except:
            break

threading.Thread(target=listen, daemon=True).start()

# Sending loop
while True:
    msg = input("Enter message (type 'quit' to exit): ")
    if msg.lower() == "quit":
        print("Exiting...")
        client.close()
        break
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, msg.encode(), None)
    client.send(json.dumps({
        "type": "MESSAGE",
        "from": username,
        "to": receiver,
        "ciphertext": base64.b64encode(ct).decode(),
        "nonce": base64.b64encode(nonce).decode()
    }).encode())
    save_message(username, "sent", receiver, base64.b64encode(ct).decode(), msg)
