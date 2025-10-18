import socket
import threading
import json

HOST = "127.0.0.1"
PORT = 5000

clients = {}  # Maps usernames to their socket connections
shutdown_flag = False

def handle_client(client_socket):
    try:
        # First message must be REGISTER
        data = client_socket.recv(4096)
        message = json.loads(data.decode())
        if message["type"] != "REGISTER":
            print("[SERVER] First message from client must be REGISTER.")
            client_socket.close()
            return

        username = message["username"]
        clients[username] = client_socket
        print(f"[SERVER] Registered user: {username}")

    except Exception as e:
        print(f"[SERVER] Error during registration: {e}")
        client_socket.close()
        return

    # Now handle messages from this client
    while True:
        try:
            data = client_socket.recv(4096)
            if not data:
                break

            message = json.loads(data.decode())
            receiver = message.get("to")

            if receiver in clients:
                clients[receiver].send(data)

                if message["type"] == "MESSAGE":
                    print(f"[SERVER] Forwarded ciphertext from {message['from']} to {receiver}")
                elif message["type"] == "KEY_EXCHANGE":
                    print(f"[SERVER] Forwarded encrypted session key from {message['from']} to {receiver}")
            else:
                print(f"[SERVER] Receiver {receiver} not connected.")
        except Exception as e:
            print(f"[SERVER] Error handling message: {e}")
            break

    client_socket.close()
    print(f"[SERVER] Client {username} disconnected.")
    if username in clients:
        del clients[username]

def accept_clients(server_socket):
    while not shutdown_flag:
        try:
            client_sock, addr = server_socket.accept()
            print(f"[SERVER] Connection from {addr}")
            threading.Thread(target=handle_client, args=(client_sock,), daemon=True).start()
        except socket.timeout:
            continue
        except Exception as e:
            print(f"[SERVER] Accept error: {e}")
            break

def shutdown_listener():
    global shutdown_flag
    while True:
        cmd = input("Type 'exit' to stop server: ")
        if cmd.lower() == "exit":
            shutdown_flag = True
            print("[SERVER] Shutting down server...")
            break

# --- Main server setup ---
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.settimeout(1.0)  # Allows graceful shutdown checking
server.bind((HOST, PORT))
server.listen(5)

print(f"[SERVER] Listening on {HOST}:{PORT}")

# Start shutdown listener
threading.Thread(target=shutdown_listener, daemon=True).start()

# Start accepting clients
accept_clients(server)

server.close()
print("[SERVER] Server socket closed.")
