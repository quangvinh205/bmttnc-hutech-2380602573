import os
import queue
import threading
import warnings
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.utils import CryptographyDeprecationWarning

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)


class DHKeyPairUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Lab 04 - Câu 02: Diffie-Hellman Key Pair UI")
        self.root.geometry("760x620")
        self.root.minsize(640, 520)

        self.server_private_key = None
        self.server_public_key = None
        self.last_generated_pem_path = None
        self._is_generating = False
        self._ui_queue = queue.Queue()
        self.default_pem_path = os.path.normpath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_public_key.pem")
        )

        self._build_ui()

    @staticmethod
    def _normalize_path(path):
        return os.path.normcase(os.path.normpath(os.path.abspath(path)))

    def _poll_ui_queue(self):
        if not self.root.winfo_exists():
            return
        while True:
            try:
                callback = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            callback()
        if self._is_generating and self.root.winfo_exists():
            self.root.after(50, self._poll_ui_queue)

    def _set_generating_state(self, is_generating):
        self._is_generating = is_generating
        btn_state = tk.DISABLED if is_generating else tk.NORMAL
        combo_state = tk.DISABLED if is_generating else "readonly"
        self.gen_btn.configure(state=btn_state)
        self.derive_btn.configure(state=btn_state)
        self.browse_btn.configure(state=btn_state)
        self.key_size_combo.configure(state=combo_state)

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # Server Section
        server_frame = ttk.LabelFrame(main, text="1. Server — Sinh tham số & cặp khóa DH", padding=10)
        server_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        ctrl_srv = ttk.Frame(server_frame)
        ctrl_srv.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(ctrl_srv, text="Key size (bits):").pack(side=tk.LEFT, padx=(0, 6))
        self.key_size_var = tk.StringVar(value="2048")
        self.key_size_combo = ttk.Combobox(
            ctrl_srv, textvariable=self.key_size_var, values=("1024", "2048"), width=8, state="readonly"
        )
        self.key_size_combo.pack(side=tk.LEFT, padx=(0, 12))

        self.gen_btn = ttk.Button(ctrl_srv, text="Tạo Server Key Pair & Lưu PEM", command=self.generate_server_keys)
        self.gen_btn.pack(side=tk.LEFT, padx=(0, 10))

        self.srv_status_var = tk.StringVar(value="Sẵn sàng")
        ttk.Label(ctrl_srv, textvariable=self.srv_status_var, foreground="#1d4ed8").pack(side=tk.LEFT)

        self.pem_text = scrolledtext.ScrolledText(server_frame, height=9, font=("Consolas", 9))
        self.pem_text.pack(fill=tk.BOTH, expand=True)

        # Client Section
        client_frame = ttk.LabelFrame(main, text="2. Client — Đọc Server Public Key & Tính Shared Secret", padding=10)
        client_frame.pack(fill=tk.BOTH, expand=True)

        path_row = ttk.Frame(client_frame)
        path_row.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(path_row, text="File PEM:").pack(side=tk.LEFT, padx=(0, 6))
        self.pem_path_var = tk.StringVar(value=self.default_pem_path)
        ttk.Entry(path_row, textvariable=self.pem_path_var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.browse_btn = ttk.Button(path_row, text="Chọn file...", command=self.browse_pem)
        self.browse_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.derive_btn = ttk.Button(path_row, text="Tính Shared Secret", command=self.derive_client_secret)
        self.derive_btn.pack(side=tk.LEFT)

        self.verify_var = tk.StringVar(value="Trạng thái: Chưa tính toán")
        self.verify_label = ttk.Label(client_frame, textvariable=self.verify_var, foreground="#374151")
        self.verify_label.pack(anchor=tk.W, pady=(0, 6))

        self.secret_text = scrolledtext.ScrolledText(client_frame, height=8, font=("Consolas", 9))
        self.secret_text.pack(fill=tk.BOTH, expand=True)

        # Load existing PEM if present
        if os.path.isfile(self.default_pem_path):
            try:
                with open(self.default_pem_path, "r", encoding="utf-8") as f:
                    self.pem_text.insert("1.0", f.read())
                self.srv_status_var.set("Đã tải sẵn server_public_key.pem")
            except Exception:
                pass

    def browse_pem(self):
        path = filedialog.askopenfilename(
            title="Chọn file server_public_key.pem",
            initialdir=os.path.dirname(self.default_pem_path),
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
        )
        if path:
            self.pem_path_var.set(os.path.normpath(path))

    def generate_server_keys(self):
        if self._is_generating:
            return
        try:
            key_size = int(self.key_size_var.get())
        except ValueError:
            messagebox.showwarning("Key size không hợp lệ", "Vui lòng chọn kích thước khóa hợp lệ (1024 hoặc 2048).")
            return

        raw_path = self.pem_path_var.get().strip()
        out_path = os.path.normpath(os.path.abspath(raw_path)) if raw_path else self.default_pem_path
        if os.path.isdir(out_path):
            messagebox.showwarning("Đường dẫn không hợp lệ", f"Đường dẫn là thư mục, không phải file:\n{out_path}")
            return

        self._set_generating_state(True)
        self.srv_status_var.set(f"Đang sinh tham số DH {key_size}-bit (vui lòng đợi)...")
        self.root.after(50, self._poll_ui_queue)
        threading.Thread(
            target=self._generate_worker,
            args=(key_size, out_path, not bool(raw_path)),
            daemon=True,
        ).start()

    def _generate_worker(self, key_size, out_path, update_path_var=False):
        try:
            parameters = dh.generate_parameters(generator=2, key_size=key_size)
            private_key = parameters.generate_private_key()
            public_key = private_key.public_key()
            pem_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            parent_dir = os.path.dirname(out_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            with open(out_path, "wb") as f:
                f.write(pem_bytes)

            pem_str = pem_bytes.decode("utf-8")
            norm_out_path = self._normalize_path(out_path)

            def _done():
                self.server_private_key = private_key
                self.server_public_key = public_key
                self.last_generated_pem_path = norm_out_path
                if update_path_var:
                    self.pem_path_var.set(out_path)
                self.pem_text.delete("1.0", tk.END)
                self.pem_text.insert("1.0", pem_str)
                self.srv_status_var.set(f"Đã tạo và lưu {os.path.basename(out_path)}")
                self._set_generating_state(False)

            self._ui_queue.put(_done)
        except Exception as exc:
            err_msg = str(exc)

            def _err():
                self.srv_status_var.set("Lỗi sinh khóa")
                self._set_generating_state(False)
                messagebox.showerror("Lỗi", err_msg)

            self._ui_queue.put(_err)

    def derive_client_secret(self):
        if self._is_generating:
            return
        raw_path = self.pem_path_var.get().strip()
        if not raw_path:
            messagebox.showwarning("Thiếu file", "Vui lòng nhập hoặc chọn đường dẫn file PEM.")
            return
        pem_path = os.path.normpath(os.path.abspath(raw_path))
        if not os.path.isfile(pem_path):
            messagebox.showwarning(
                "Thiếu file",
                f"Không tìm thấy file:\n{pem_path}\nHãy bấm 'Tạo Server Key Pair & Lưu PEM' trước.",
            )
            return
        try:
            with open(pem_path, "rb") as f:
                server_public_key = serialization.load_pem_public_key(f.read())

            if not isinstance(server_public_key, dh.DHPublicKey):
                raise ValueError("File PEM không phải là Diffie-Hellman Public Key hợp lệ.")

            parameters = server_public_key.parameters()
            client_private_key = parameters.generate_private_key()
            client_public_key = client_private_key.public_key()

            client_shared = client_private_key.exchange(server_public_key)

            self.secret_text.delete("1.0", tk.END)
            self.secret_text.insert(
                tk.END, f"Client Shared Secret ({len(client_shared)} bytes):\n{client_shared.hex()}\n"
            )

            norm_pem_path = self._normalize_path(pem_path)
            if self.server_private_key is not None and norm_pem_path == self.last_generated_pem_path:
                try:
                    server_shared = self.server_private_key.exchange(client_public_key)
                    matched = server_shared == client_shared
                    self.secret_text.insert(
                        tk.END, f"\nServer Shared Secret ({len(server_shared)} bytes):\n{server_shared.hex()}\n"
                    )
                    if matched:
                        self.verify_var.set("Trạng thái: KHỚP 100% giữa Client và Server!")
                        self.verify_label.configure(foreground="#15803d")
                    else:
                        self.verify_var.set("Trạng thái: KHÔNG KHỚP (file PEM khác khóa Server hiện tại)")
                        self.verify_label.configure(foreground="#b45309")
                except Exception:
                    self.verify_var.set("Trạng thái: KHÔNG KHỚP (file PEM có tham số khác khóa Server hiện tại)")
                    self.verify_label.configure(foreground="#b45309")
            else:
                self.verify_var.set("Trạng thái: Đã tính Shared Secret thành công từ file PEM")
                self.verify_label.configure(foreground="#15803d")
        except Exception as exc:
            self.verify_var.set("Trạng thái: Lỗi tính Shared Secret")
            self.verify_label.configure(foreground="#dc2626")
            messagebox.showerror("Lỗi", f"Không thể tính Shared Secret:\n{exc}")


if __name__ == "__main__":
    root = tk.Tk()
    app = DHKeyPairUI(root)
    root.mainloop()
