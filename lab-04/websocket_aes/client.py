import asyncio
import json
import sys
import tornado.httpclient
import tornado.iostream
import tornado.websocket
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# Đảm bảo nhập/xuất tiếng Việt UTF-8 trên console Windows
for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")


def decrypt_aes_cbc(key_hex: str, iv_hex: str, ciphertext_hex: str) -> str:
    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")


async def run_client():
    url = "ws://localhost:8888/websocket/"
    print(f"Connecting to {url} ...", flush=True)
    try:
        conn = await tornado.websocket.websocket_connect(
            url=url,
            ping_interval=10,
            ping_timeout=10,
        )
    except (
        ConnectionRefusedError,
        OSError,
        tornado.httpclient.HTTPClientError,
        TimeoutError,
    ) as exc:
        print(
            f"Không thể kết nối tới server ({url}). Hãy đảm bảo server.py đang chạy. Chi tiết: {exc}",
            flush=True,
        )
        return

    print("Connected to AES WebSocket Server!", flush=True)

    try:
        while True:
            try:
                message = await asyncio.to_thread(
                    input, "Nhập thông điệp gửi server ('exit' để thoát): "
                )
            except (EOFError, KeyboardInterrupt):
                print(flush=True)
                break

            if message.strip().lower() == "exit":
                break
            if not message:
                continue

            try:
                await conn.write_message(message)
                response = await conn.read_message()
            except (
                tornado.websocket.WebSocketClosedError,
                tornado.iostream.StreamClosedError,
                OSError,
            ):
                print("Kết nối tới server đã bị đóng.", flush=True)
                break

            if response is None:
                print("Server đã ngắt kết nối.", flush=True)
                break

            if isinstance(response, bytes):
                response = response.decode("utf-8", errors="replace")

            try:
                data = json.loads(response)
                verified = decrypt_aes_cbc(
                    data["aes_key_hex"], data["iv_hex"], data["ciphertext_hex"]
                )
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                print(f"Lỗi xử lý phản hồi từ server: {exc}", flush=True)
                continue

            print("----- Kết quả mã hóa AES từ Server -----", flush=True)
            print("  AES Key (hex)   :", data["aes_key_hex"], flush=True)
            print("  IV (hex)        :", data["iv_hex"], flush=True)
            print("  Ciphertext (hex):", data["ciphertext_hex"], flush=True)
            print("  Kiểm chứng giải mã:", verified, flush=True)
            if verified == message:
                print("  Trạng thái      : KHỚP 100%", flush=True)
            else:
                print("  Trạng thái      : KHÔNG KHỚP!", flush=True)
            print("----------------------------------------", flush=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        try:
            conn.close()
            await asyncio.sleep(0.05)
        except Exception:
            pass
        print("Disconnected.", flush=True)


def main():
    try:
        if sys.platform == "win32":
            asyncio.run(run_client(), loop_factory=asyncio.SelectorEventLoop)
        else:
            asyncio.run(run_client())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
