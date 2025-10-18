import socket, json, threading, os, base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from client_base import load_keys, save_message

HOST = "127.0.0.1"
PORT = 5000
username = "bob"
receiver = "alice"  # Bob sends to Alice

private_key, public_key = load_keys(username)
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect((HOST, PORT))

# Register
client.send(json.dumps({
    "type": "REGISTER",
    "username": username,
    "public_key": public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
}).encode())

aes_key = None

# Listening thread
def listen():
    global aes_key
    while True:
        try:
            data = client.recv(4096)
            if data:
                msg = json.loads(data.decode())
                if msg["type"] == "KEY_EXCHANGE" and msg["to"] == username:
                    encrypted_key = base64.b64decode(msg["encrypted_key"])
                    aes_key = private_key.decrypt(
                        encrypted_key,
                        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                     algorithm=hashes.SHA256(),
                                     label=None)
                    )
                    print("[INFO] AES session key received.")
                elif msg["type"] == "MESSAGE" and msg["to"] == username:
                    ct = base64.b64decode(msg["ciphertext"])
                    nonce = base64.b64decode(msg["nonce"])
                    aesgcm = AESGCM(aes_key)
                    plaintext = aesgcm.decrypt(nonce, ct, None).decode()
                    print(f"\nEncrypted: {msg['ciphertext']}")
                    print(f"Decrypted: {plaintext}")
                    save_message(username, "received", msg["from"], msg["ciphertext"], plaintext)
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
    if aes_key is None:
        print("Waiting for AES session key...")
        continue
    nonce = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(nonce, msg.encode(), None)
    client.send(json.dumps({
        "type": "MESSAGE",
        "from": username,
        "to": receiver,
        "ciphertext": base64.b64encode(ct).decode(),
        "nonce": base64.b64encode(nonce).decode()
    }).encode())
    save_message(username, "sent", receiver, base64.b64encode(ct).decode(), msg)
