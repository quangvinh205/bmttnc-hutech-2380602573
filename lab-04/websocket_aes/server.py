import asyncio
import json
import sys
import tornado.web
import tornado.websocket
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

# Đảm bảo hiển thị tiếng Việt UTF-8 trên console Windows
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

# Khóa AES 128-bit dùng cho phiên server
AES_KEY = get_random_bytes(16)
PORT = 8888


def encrypt_aes_cbc(key: bytes, plaintext: str) -> dict:
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return {
        "plaintext": plaintext,
        "aes_key_hex": key.hex(),
        "iv_hex": cipher.iv.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "encrypted_full_hex": (cipher.iv + ciphertext).hex(),
    }


class AESWebSocketServer(tornado.websocket.WebSocketHandler):
    clients = set()

    def check_origin(self, origin):
        return True

    def open(self):
        AESWebSocketServer.clients.add(self)
        print(f"Client connected. Total clients: {len(AESWebSocketServer.clients)}", flush=True)

    def on_message(self, message):
        if isinstance(message, bytes):
            message = message.decode("utf-8", errors="replace")
        print(f"Received from client: {message}", flush=True)
        result = encrypt_aes_cbc(AES_KEY, message)
        print(f"Encrypted (AES-CBC hex): {result['encrypted_full_hex']}", flush=True)
        try:
            self.write_message(json.dumps(result, ensure_ascii=False))
        except tornado.websocket.WebSocketClosedError:
            AESWebSocketServer.clients.discard(self)

    def on_close(self):
        AESWebSocketServer.clients.discard(self)
        print(f"Client disconnected. Total clients: {len(AESWebSocketServer.clients)}", flush=True)


async def run_server():
    app = tornado.web.Application(
        [(r"/websocket/", AESWebSocketServer)],
        websocket_ping_interval=10,
        websocket_ping_timeout=10,
    )
    try:
        server = app.listen(PORT)
    except OSError as exc:
        print(f"Không thể khởi động server trên cổng {PORT}: {exc}", flush=True)
        return

    print(f"AES WebSocket Server is running at ws://localhost:{PORT}/websocket/", flush=True)
    print(f"Server AES-128 Key (hex): {AES_KEY.hex()}", flush=True)

    try:
        # Vòng lặp ngủ ngắn giúp Windows xử lý Ctrl+C kịp thời
        while True:
            await asyncio.sleep(0.5)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        print("\nĐang dừng AES WebSocket Server...", flush=True)
        for client in list(AESWebSocketServer.clients):
            try:
                client.close(code=1001, reason="Server shutting down")
            except Exception:
                pass
        server.stop()
        await asyncio.sleep(0.05)
        print("Server đã dừng.", flush=True)


def main():
    try:
        if sys.platform == "win32":
            asyncio.run(run_server(), loop_factory=asyncio.SelectorEventLoop)
        else:
            asyncio.run(run_server())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
