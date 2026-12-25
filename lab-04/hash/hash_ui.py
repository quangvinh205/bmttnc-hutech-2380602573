import hashlib
import tkinter as tk
from tkinter import messagebox, ttk
from Crypto.Hash import SHA3_256


def left_rotate(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def md5_manual(message: bytes) -> str:
    a = 0x67452301
    b = 0xEFCDAB89
    c = 0x98BADCFE
    d = 0x10325476

    original_length = len(message)
    message += b"\x80"
    while len(message) % 64 != 56:
        message += b"\x00"
    message += original_length.to_bytes(8, "little")

    for i in range(0, len(message), 64):
        block = message[i:i + 64]
        words = [int.from_bytes(block[j:j + 4], "little") for j in range(0, 64, 4)]
        a0, b0, c0, d0 = a, b, c, d

        for j in range(64):
            if j < 16:
                f = (b & c) | ((~b) & d)
                g = j
            elif j < 32:
                f = (d & b) | ((~d) & c)
                g = (5 * j + 1) % 16
            elif j < 48:
                f = b ^ c ^ d
                g = (3 * j + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * j) % 16

            temp = d
            d = c
            c = b
            b = b + left_rotate((a + f + 0x5A827999 + words[g]) & 0xFFFFFFFF, 3)
            a = temp

        a = (a + a0) & 0xFFFFFFFF
        b = (b + b0) & 0xFFFFFFFF
        c = (c + c0) & 0xFFFFFFFF
        d = (d + d0) & 0xFFFFFFFF

    return "{:08x}{:08x}{:08x}{:08x}".format(a, b, c, d)


def compute_all_hashes(text: str) -> dict:
    data = text.encode("utf-8")
    return {
        "MD5 (Tự cài đặt)": md5_manual(data),
        "MD5 (hashlib)": hashlib.md5(data).hexdigest(),
        "SHA-256 (hashlib)": hashlib.sha256(data).hexdigest(),
        "SHA-3-256 (PyCryptodome)": SHA3_256.new(data).hexdigest(),
        "BLAKE2b-512 (hashlib)": hashlib.blake2b(data, digest_size=64).hexdigest(),
    }


class HashUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Lab 04 - Câu 03: Công cụ Hàm Băm (MD5 / SHA-256 / SHA-3 / BLAKE2)")
        self.root.geometry("780x540")
        self.root.minsize(680, 480)
        self.result_vars = {}
        self._build_ui()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        # Input area
        input_frame = ttk.LabelFrame(main, text="Chuỗi văn bản đầu vào", padding=10)
        input_frame.pack(fill=tk.X, pady=(0, 12))

        self.input_text = tk.Text(input_frame, height=4, font=("Consolas", 10))
        self.input_text.pack(fill=tk.X, pady=(0, 8))

        btn_row = ttk.Frame(input_frame)
        btn_row.pack(fill=tk.X)

        ttk.Button(btn_row, text="Băm tất cả", command=self.hash_now).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_row, text="Xóa", command=self.clear_all).pack(side=tk.LEFT)

        self.status_var = tk.StringVar(value="Nhập chuỗi rồi bấm 'Băm tất cả'")
        ttk.Label(btn_row, textvariable=self.status_var, foreground="#1d4ed8").pack(side=tk.RIGHT)

        # Results area
        res_frame = ttk.LabelFrame(main, text="Kết quả mã băm (Hex)", padding=10)
        res_frame.pack(fill=tk.BOTH, expand=True)
        res_frame.columnconfigure(1, weight=1)

        algos = [
            "MD5 (Tự cài đặt)",
            "MD5 (hashlib)",
            "SHA-256 (hashlib)",
            "SHA-3-256 (PyCryptodome)",
            "BLAKE2b-512 (hashlib)",
        ]

        for idx, name in enumerate(algos):
            ttk.Label(res_frame, text=f"{name}:", width=24).grid(row=idx, column=0, sticky=tk.W, pady=6, padx=(0, 8))
            var = tk.StringVar()
            self.result_vars[name] = var
            entry = ttk.Entry(res_frame, textvariable=var, font=("Consolas", 9), state="readonly")
            entry.grid(row=idx, column=1, sticky=tk.EW, pady=6, padx=(0, 8))
            ttk.Button(res_frame, text="Copy", width=8, command=lambda n=name: self.copy_result(n)).grid(
                row=idx, column=2, pady=6
            )

    def hash_now(self):
        text = self.input_text.get("1.0", "end-1c")
        if text == "":
            messagebox.showwarning("Thông báo", "Vui lòng nhập chuỗi văn bản cần băm.")
            return
        results = compute_all_hashes(text)
        for name, value in results.items():
            self.result_vars[name].set(value)
        self.status_var.set(f"Đã băm thành công ({len(text.encode('utf-8'))} bytes UTF-8)")

    def copy_result(self, name):
        value = self.result_vars[name].get()
        if not value:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status_var.set(f"Đã copy {name}")

    def clear_all(self):
        self.input_text.delete("1.0", tk.END)
        for var in self.result_vars.values():
            var.set("")
        self.status_var.set("Đã xóa")


if __name__ == "__main__":
    root = tk.Tk()
    app = HashUI(root)
    root.mainloop()
