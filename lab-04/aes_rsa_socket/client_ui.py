import queue
import socket
import threading
import tkinter as tk
from tkinter import scrolledtext, messagebox, ttk
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad


def encrypt_message(key, message):
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode("utf-8"), AES.block_size))
    return cipher.iv + ciphertext


def decrypt_message(key, encrypted_message):
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_message.decode("utf-8")


class AESRSAClientUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Lab 04 - Câu 01: AES & RSA Socket Client")
        self.root.geometry("640x520")
        self.root.minsize(560, 440)

        self.client_socket = None
        self.aes_key = None
        self.connected = False
        self._connecting = False
        self._closing = False
        self._lock = threading.Lock()
        self._ui_queue = queue.Queue()
        self._after_id = None

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._after_id = self.root.after(20, self._poll_ui_queue)

    def _safe_after(self, callback):
        if not self._closing:
            self._ui_queue.put(callback)

    def _poll_ui_queue(self):
        if self._closing:
            return
        while True:
            try:
                callback = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if self._closing or not self.root.winfo_exists():
                    return
                callback()
            except tk.TclError:
                pass
        if not self._closing:
            try:
                if self.root.winfo_exists():
                    self._after_id = self.root.after(20, self._poll_ui_queue)
            except tk.TclError:
                pass

    def _build_ui(self):
        main_frame = ttk.Frame(self.root, padding=12)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Connection bar
        conn_frame = ttk.LabelFrame(main_frame, text="Kết nối Server", padding=8)
        conn_frame.pack(fill=tk.X, pady=(0, 8))
        conn_frame.columnconfigure(5, weight=1)

        ttk.Label(conn_frame, text="Host:").grid(row=0, column=0, padx=(0, 4))
        self.host_var = tk.StringVar(value="localhost")
        self.host_entry = ttk.Entry(conn_frame, textvariable=self.host_var, width=16)
        self.host_entry.grid(row=0, column=1, padx=(0, 10))

        ttk.Label(conn_frame, text="Port:").grid(row=0, column=2, padx=(0, 4))
        self.port_var = tk.StringVar(value="12345")
        self.port_entry = ttk.Entry(conn_frame, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=0, column=3, padx=(0, 10))

        self.connect_btn = ttk.Button(conn_frame, text="Kết nối", command=self.toggle_connection)
        self.connect_btn.grid(row=0, column=4, padx=(0, 8))

        self.status_var = tk.StringVar(value="Chưa kết nối")
        self.status_label = ttk.Label(conn_frame, textvariable=self.status_var, foreground="#b91c1c")
        self.status_label.grid(row=0, column=5, sticky=tk.W)

        # Key info
        self.key_var = tk.StringVar(value="AES Session Key: (chưa trao đổi)")
        ttk.Label(main_frame, textvariable=self.key_var, font=("Consolas", 9)).pack(anchor=tk.W, pady=(0, 6))

        # Chat log
        self.chat_area = scrolledtext.ScrolledText(
            main_frame, wrap=tk.WORD, state=tk.DISABLED, font=("Consolas", 10)
        )
        self.chat_area.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        # Message input
        input_frame = ttk.Frame(main_frame)
        input_frame.pack(fill=tk.X)

        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(input_frame, textvariable=self.msg_var, state=tk.DISABLED)
        self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.msg_entry.bind("<Return>", lambda _e: self.send_message())

        self.send_btn = ttk.Button(input_frame, text="Gửi", command=self.send_message, state=tk.DISABLED)
        self.send_btn.pack(side=tk.RIGHT)

    def append_chat(self, text):
        def _update():
            if self._closing or not self.root.winfo_exists():
                return
            try:
                self.chat_area.configure(state=tk.NORMAL)
                self.chat_area.insert(tk.END, text + "\n")
                self.chat_area.see(tk.END)
                self.chat_area.configure(state=tk.DISABLED)
            except tk.TclError:
                pass
        self._safe_after(_update)

    def set_connected_state(self, is_connected, status_text, color):
        def _update():
            if self._closing or not self.root.winfo_exists():
                return
            try:
                self.status_var.set(status_text)
                self.status_label.configure(foreground=color)
                self.connect_btn.configure(text="Ngắt kết nối" if is_connected else "Kết nối", state=tk.NORMAL)
                conn_entry_state = tk.DISABLED if is_connected else tk.NORMAL
                self.host_entry.configure(state=conn_entry_state)
                self.port_entry.configure(state=conn_entry_state)
                entry_state = tk.NORMAL if is_connected else tk.DISABLED
                self.msg_entry.configure(state=entry_state)
                self.send_btn.configure(state=entry_state)
                if is_connected:
                    self.msg_entry.focus_set()
            except tk.TclError:
                pass
        self._safe_after(_update)

    def toggle_connection(self):
        if self.connected:
            self.disconnect()
        else:
            if self._connecting:
                return
            host = self.host_var.get().strip()
            if not host:
                messagebox.showerror("Lỗi", "Host không được để trống.")
                return
            try:
                port = int(self.port_var.get().strip())
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                messagebox.showerror("Lỗi", "Port phải là số nguyên hợp lệ (1-65535).")
                return
            self._connecting = True
            self.connect_btn.configure(state=tk.DISABLED)
            self.host_entry.configure(state=tk.DISABLED)
            self.port_entry.configure(state=tk.DISABLED)
            self.status_var.set("Đang sinh khóa RSA & kết nối...")
            self.status_label.configure(foreground="#b45309")
            threading.Thread(target=self._connect_worker, args=(host, port), daemon=True).start()

    def _connect_worker(self, host, port):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((host, port))

            client_key = RSA.generate(2048)

            # Receive server's public key
            server_pub_bytes = sock.recv(4096)
            if not server_pub_bytes:
                raise ConnectionError("Server đóng kết nối khi trao đổi khóa công khai.")
            _server_public_key = RSA.import_key(server_pub_bytes)

            # Send client's public key
            sock.sendall(client_key.publickey().export_key(format="PEM"))

            # Receive & decrypt AES key
            encrypted_aes_key = sock.recv(4096)
            if not encrypted_aes_key:
                raise ConnectionError("Không nhận được khóa AES từ server.")
            cipher_rsa = PKCS1_OAEP.new(client_key)
            aes_key = cipher_rsa.decrypt(encrypted_aes_key)
            sock.settimeout(None)

            with self._lock:
                if self._closing:
                    sock.close()
                    self._connecting = False
                    return
                self.client_socket = sock
                self.aes_key = aes_key
                self.connected = True
                self._connecting = False

            key_hex = aes_key.hex()
            self._safe_after(lambda: self.key_var.set(f"AES Session Key (hex): {key_hex}"))
            self.set_connected_state(True, f"Đã kết nối ({host}:{port})", "#15803d")
            self.append_chat(f"[Hệ thống] Đã kết nối tới {host}:{port} và trao đổi khóa AES thành công.")

            threading.Thread(target=self._receive_loop, args=(sock, aes_key), daemon=True).start()
        except Exception as exc:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            with self._lock:
                self._connecting = False
            if not self._closing:
                self.set_connected_state(False, "Kết nối thất bại", "#b91c1c")
                self.append_chat(f"[Lỗi] Không thể kết nối: {exc}")

    def _receive_loop(self, sock, aes_key):
        while self.connected and self.client_socket is sock:
            try:
                encrypted_message = sock.recv(4096)
                if not encrypted_message:
                    break
            except OSError:
                break
            try:
                decrypted_message = decrypt_message(aes_key, encrypted_message)
                self.append_chat(f"Nhận: {decrypted_message}")
            except (ValueError, UnicodeDecodeError) as exc:
                self.append_chat(f"[Lỗi giải mã] {exc}")

        should_disconnect = False
        with self._lock:
            if self.connected and self.client_socket is sock:
                should_disconnect = True
        if should_disconnect:
            self.append_chat("[Hệ thống] Kết nối tới server đã đóng.")
            self.disconnect(send_exit=False)

    def send_message(self):
        with self._lock:
            if not self.connected or not self.client_socket or not self.aes_key:
                return
            sock = self.client_socket
            aes_key = self.aes_key
        message = self.msg_var.get().strip()
        if not message:
            return
        try:
            encrypted = encrypt_message(aes_key, message)
            sock.sendall(encrypted)
            self.append_chat(f"Bạn: {message}")
            self.msg_var.set("")
            if message == "exit":
                self.disconnect(send_exit=False)
        except Exception as exc:
            self.append_chat(f"[Lỗi gửi tin] {exc}")
            self.disconnect(send_exit=False)

    def disconnect(self, send_exit=True, update_ui=True):
        with self._lock:
            sock = self.client_socket
            aes_key = self.aes_key
            self.connected = False
            self.client_socket = None
            self.aes_key = None

        if sock:
            try:
                if send_exit and aes_key:
                    sock.sendall(encrypt_message(aes_key, "exit"))
            except Exception:
                pass
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

        if update_ui and not self._closing:
            self._safe_after(lambda: self.key_var.set("AES Session Key: (chưa trao đổi)"))
            self.set_connected_state(False, "Đã ngắt kết nối", "#b91c1c")

    def on_close(self):
        self._closing = True
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        self.disconnect(send_exit=True, update_ui=False)
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = AESRSAClientUI(root)
    root.mainloop()
