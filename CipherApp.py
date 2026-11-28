import os
import sys
import random
import tempfile
import subprocess
from abc import ABC, abstractmethod
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad


# Базовий інтерфейс для всіх шифрів
class BaseCipher(ABC):
    ALPHABETS = {
        "Українська": "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя",
        "Англійська": "abcdefghijklmnopqrstuvwxyz",
    }

    @property
    @abstractmethod
    def name(self) -> str:
        pass

    @abstractmethod
    def validate_key(self, key: str):
        pass

    @abstractmethod
    def validate_data(self, data: str) -> str:
        pass

    @abstractmethod
    def encrypt(self, data: str, key: str, lang: str) -> str:
        pass

    @abstractmethod
    def decrypt(self, data: str, key: str, lang: str) -> str:
        pass


# Шифр Цезаря (Робота №1)
class CaesarCipher(BaseCipher):
    @property
    def name(self) -> str:
        return "Шифр Цезаря"

    def validate_key(self, key: str) -> int:
        key = key.strip()
        if not key:
            raise ValueError("Ключ не може бути порожнім.")
        try:
            return int(key)
        except ValueError:
            raise ValueError("Ключ для шифру Цезаря має бути цілим числом.")

    def validate_data(self, data: str) -> str:
        if not isinstance(data, str) or not data.strip():
            raise ValueError("Вхідний текст не може бути порожнім.")
        return data

    def _transform(self, data: str, shift: int, lang: str, decrypt: bool = False) -> str:
        alphabet_lower = self.ALPHABETS[lang]
        alphabet_upper = alphabet_lower.upper()
        n = len(alphabet_lower)
        k = shift % n

        result = []
        for ch in data:
            if ch in alphabet_lower:
                idx = alphabet_lower.index(ch)
                new_idx = (idx + n - k) % n if decrypt else (idx + k) % n
                result.append(alphabet_lower[new_idx])
            elif ch in alphabet_upper:
                idx = alphabet_upper.index(ch)
                new_idx = (idx + n - k) % n if decrypt else (idx + k) % n
                result.append(alphabet_upper[new_idx])
            else:
                result.append(ch)
        return "".join(result)

    def encrypt(self, data: str, key: str, lang: str) -> str:
        valid_data = self.validate_data(data)
        valid_key = self.validate_key(key)
        return self._transform(valid_data, valid_key, lang, decrypt=False)

    def decrypt(self, data: str, key: str, lang: str) -> str:
        valid_data = self.validate_data(data)
        valid_key = self.validate_key(key)
        return self._transform(valid_data, valid_key, lang, decrypt=True)


# Шифр Тритеміуса (Робота №2)
class TrithemiusCipher(BaseCipher):
    def validate_data(self, data: str) -> str:
        if not isinstance(data, str) or not data.strip():
            raise ValueError("Вхідний текст не може бути порожнім.")
        return data

    def _transform(self, data: str, lang: str, shift_func, decrypt: bool = False) -> str:
        alphabet_lower = self.ALPHABETS[lang]
        alphabet_upper = alphabet_lower.upper()
        n = len(alphabet_lower)

        result = []
        for p, ch in enumerate(data):
            k = shift_func(p) % n
            if ch in alphabet_lower:
                idx = alphabet_lower.index(ch)
                new_idx = (idx + n - k) % n if decrypt else (idx + k) % n
                result.append(alphabet_lower[new_idx])
            elif ch in alphabet_upper:
                idx = alphabet_upper.index(ch)
                new_idx = (idx + n - k) % n if decrypt else (idx + k) % n
                result.append(alphabet_upper[new_idx])
            else:
                result.append(ch)
        return "".join(result)


class TrithemiusLinearCipher(TrithemiusCipher):
    key_fields = ("A:", "B:")

    @property
    def name(self) -> str:
        return "Тритеміуса (лінійний)"

    def validate_key(self, key) -> tuple[int, int]:
        parts = key.split(",") if isinstance(key, str) else key
        if len(parts) != 2 or not all(str(p).strip() for p in parts):
            raise ValueError("Введіть два коефіцієнти (A та B).")
        try:
            return int(parts[0]), int(parts[1])
        except ValueError:
            raise ValueError("Коефіцієнти A та B мають бути цілими числами.")

    def encrypt(self, data: str, key, lang: str) -> str:
        valid_data = self.validate_data(data)
        a, b = self.validate_key(key)
        return self._transform(valid_data, lang, lambda p: a * p + b, decrypt=False)

    def decrypt(self, data: str, key, lang: str) -> str:
        valid_data = self.validate_data(data)
        a, b = self.validate_key(key)
        return self._transform(valid_data, lang, lambda p: a * p + b, decrypt=True)


class TrithemiusNonlinearCipher(TrithemiusCipher):
    key_fields = ("A:", "B:", "C:")

    @property
    def name(self) -> str:
        return "Тритеміуса (нелінійний)"

    def validate_key(self, key) -> tuple[int, int, int]:
        parts = key.split(",") if isinstance(key, str) else key
        if len(parts) != 3 or not all(str(p).strip() for p in parts):
            raise ValueError("Введіть три коефіцієнти (A, B та C).")
        try:
            return int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            raise ValueError("Коефіцієнти A, B та C мають бути цілими числами.")

    def encrypt(self, data: str, key, lang: str) -> str:
        valid_data = self.validate_data(data)
        a, b, c = self.validate_key(key)
        return self._transform(valid_data, lang, lambda p: a * (p ** 2) + b * p + c, decrypt=False)

    def decrypt(self, data: str, key, lang: str) -> str:
        valid_data = self.validate_data(data)
        a, b, c = self.validate_key(key)
        return self._transform(valid_data, lang, lambda p: a * (p ** 2) + b * p + c, decrypt=True)


class TrithemiusMottoCipher(TrithemiusCipher):
    key_fields = ("Гасло:",)

    @property
    def name(self) -> str:
        return "Тритеміуса (гасло)"

    def validate_key(self, key: str, lang: str = "Українська") -> str:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("Гасло не може бути порожнім.")
        motto = key.strip().lower()
        alphabet = self.ALPHABETS[lang]
        if any(ch not in alphabet for ch in motto):
            raise ValueError(f"Гасло має містити лише літери обраної мови ({lang}).")
        return motto

    def encrypt(self, data: str, key: str, lang: str) -> str:
        valid_data = self.validate_data(data)
        motto = self.validate_key(key, lang)
        shifts = [self.ALPHABETS[lang].index(ch) for ch in motto]
        return self._transform(valid_data, lang, lambda p: shifts[p % len(shifts)], decrypt=False)

    def decrypt(self, data: str, key: str, lang: str) -> str:
        valid_data = self.validate_data(data)
        motto = self.validate_key(key, lang)
        shifts = [self.ALPHABETS[lang].index(ch) for ch in motto]
        return self._transform(valid_data, lang, lambda p: shifts[p % len(shifts)], decrypt=True)


# Книжковий шифр (Робота №3)
class BookCipher(BaseCipher):
    multiline_key = True

    @property
    def name(self) -> str:
        return "Книжковий шифр"

    def validate_data(self, data: str) -> str:
        if not isinstance(data, str) or not data.strip():
            raise ValueError("Вхідний текст не може бути порожнім.")
        return data

    def validate_key(self, key: str, lang: str = "Українська"):
        if not isinstance(key, str) or not key.strip():
            raise ValueError("Ключ-вірш не може бути порожнім.")

        alphabet = self.ALPHABETS[lang]
        rows = []
        for line in key.splitlines():
            clean_line = [ch for ch in line.lower() if ch in alphabet]
            if clean_line:
                rows.append(clean_line)

        if len(rows) == 1 and len(rows[0]) > 10:
            rows = [rows[0][i:i + 10] for i in range(0, len(rows[0]), 10)]

        if not rows:
            raise ValueError(f"У ключі-вірші не знайдено літер обраної мови ({lang}).")

        grid = {}
        char_positions = {}
        for r_idx, row in enumerate(rows, start=1):
            for c_idx, ch in enumerate(row, start=1):
                grid[(r_idx, c_idx)] = ch
                char_positions.setdefault(ch, []).append((r_idx, c_idx))

        return grid, char_positions

    def encrypt(self, data: str, key: str, lang: str) -> str:
        valid_data = self.validate_data(data)
        _, char_positions = self.validate_key(key, lang)
        alphabet = self.ALPHABETS[lang]

        codes = []
        for ch in valid_data.lower():
            if ch in alphabet:
                if ch not in char_positions:
                    raise ValueError(f"Літера '{ch}' відсутня у ключі-вірші.")
                r, c = random.choice(char_positions[ch])
                codes.append(f"{r:02d}/{c:02d}")

        if not codes:
            raise ValueError(f"У вхідному тексті немає літер обраної мови ({lang}).")
        return ", ".join(codes)

    def decrypt(self, data: str, key: str, lang: str) -> str:
        valid_data = self.validate_data(data)
        grid, _ = self.validate_key(key, lang)

        tokens = [t.strip() for t in valid_data.split(",") if t.strip()]
        if not tokens:
            raise ValueError("Шифрограма не містить кодів для розшифрування.")

        result = []
        for tok in tokens:
            parts = tok.split("/")
            if len(parts) != 2:
                raise ValueError(f"Некоректний код '{tok}'. Очікується формат РЯДОК/СТОВПЕЦЬ.")
            try:
                r, c = int(parts[0].strip()), int(parts[1].strip())
            except ValueError:
                raise ValueError(f"Координати в '{tok}' мають бути числами.")

            if (r, c) not in grid:
                raise ValueError(f"Координати {r:02d}/{c:02d} виходять за межі ключа-вірша.")
            result.append(grid[(r, c)])

        return "".join(result)


# Шифр DES з вибором режимів (Робота №5)
class DESCipher(BaseCipher):
    key_fields = ("Ключ (8 б):", "IV (8 б):")
    mode_options = ("CBC", "ECB", "CFB", "OFB")
    MODES = {
        "ECB": DES.MODE_ECB,
        "CBC": DES.MODE_CBC,
        "CFB": DES.MODE_CFB,
        "OFB": DES.MODE_OFB,
    }

    @property
    def name(self) -> str:
        return "Шифр DES"

    def validate_data(self, data: str) -> str:
        if not isinstance(data, str) or not data.strip():
            raise ValueError("Вхідний текст не може бути порожнім.")
        return data

    def validate_key(self, key):
        if len(key) != 3:
            raise ValueError("Очікуються ключ, вектор IV та режим шифрування.")
        key_str, iv_str, mode_str = key

        if mode_str not in self.MODES:
            raise ValueError(f"Невідомий режим DES: {mode_str}")

        key_bytes = key_str.encode("utf-8")
        if len(key_bytes) != 8:
            raise ValueError("Ключ для DES має містити рівно 8 байтів (8 латинських символів).")

        iv_bytes = b""
        if mode_str != "ECB":
            iv_bytes = iv_str.encode("utf-8")
            if len(iv_bytes) != 8:
                raise ValueError("Вектор ініціалізації (IV) має містити рівно 8 байтів.")

        return key_bytes, iv_bytes, mode_str

    def _create_cipher(self, key_bytes: bytes, iv_bytes: bytes, mode_str: str):
        mode = self.MODES[mode_str]
        return DES.new(key_bytes, mode) if mode_str == "ECB" else DES.new(key_bytes, mode, iv=iv_bytes)

    def encrypt(self, data: str, key, lang: str) -> str:
        valid_data = self.validate_data(data)
        key_bytes, iv_bytes, mode_str = self.validate_key(key)

        raw = valid_data.encode("utf-8")
        if mode_str in ("ECB", "CBC"):
            raw = pad(raw, DES.block_size)

        cipher = self._create_cipher(key_bytes, iv_bytes, mode_str)
        return cipher.encrypt(raw).hex()

    def decrypt(self, data: str, key, lang: str) -> str:
        valid_data = self.validate_data(data)
        key_bytes, iv_bytes, mode_str = self.validate_key(key)

        hex_clean = valid_data.strip().replace(" ", "").replace("-", "")
        try:
            encrypted = bytes.fromhex(hex_clean)
        except ValueError:
            raise ValueError("Для розшифрування DES введіть коректний 16-ковий (HEX) рядок.")

        if mode_str in ("ECB", "CBC") and len(encrypted) % DES.block_size != 0:
            raise ValueError("Довжина шифрограми для ECB/CBC має бути кратною 8 байтам.")

        cipher = self._create_cipher(key_bytes, iv_bytes, mode_str)
        decrypted = cipher.decrypt(encrypted)

        if mode_str in ("ECB", "CBC"):
            try:
                decrypted = unpad(decrypted, DES.block_size)
            except ValueError:
                raise ValueError("Помилка розшифрування: перевірте ключ, IV або режим.")

        try:
            return decrypted.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("Не вдалося декодувати текст: перевірте ключ, IV або режим.")


# Реєстр доступних шифрів
CIPHERS: dict[str, BaseCipher] = {
    "Шифр Цезаря": CaesarCipher(),
    "Тритеміуса (лінійний)": TrithemiusLinearCipher(),
    "Тритеміуса (нелінійний)": TrithemiusNonlinearCipher(),
    "Тритеміуса (гасло)": TrithemiusMottoCipher(),
    "Книжковий шифр": BookCipher(),
    "Шифр DES": DESCipher(),
}


class CipherApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Шифрувалка Максима")
        self.root.geometry("760x560")
        self.root.minsize(620, 460)
        self.current_file = None

        self._build_menu()
        self._build_toolbar()
        self._build_controls()
        self._build_text_areas()

    def _build_menu(self):
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Очистити", command=self.new_file)
        file_menu.add_command(label="Відкрити...", command=self.open_file)
        file_menu.add_command(label="Зберегти...", command=self.save_file)
        file_menu.add_command(label="Друкувати", command=self.print_file)
        file_menu.add_separator()
        file_menu.add_command(label="Вихід", command=self.exit_app)
        menubar.add_cascade(label="Файл", menu=file_menu)

        action_menu = tk.Menu(menubar, tearoff=0)
        action_menu.add_command(label="Зашифрувати", command=lambda: self.process_text(encrypt=True))
        action_menu.add_command(label="Розшифрувати", command=lambda: self.process_text(encrypt=False))
        menubar.add_cascade(label="Криптографія", menu=action_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="Про розробника", command=self.show_about)
        menubar.add_cascade(label="Довідка", menu=help_menu)

        self.root.config(menu=menubar)

    def _build_toolbar(self):
        toolbar = ttk.Frame(self.root, padding=(8, 6))
        toolbar.pack(fill=tk.X)

        buttons = [
            ("Створити", self.new_file),
            ("Відкрити", self.open_file),
            ("Зберегти", self.save_file),
            ("Друкувати", self.print_file),
            ("Про розробника", self.show_about),
            ("Вихід", self.exit_app),
        ]
        for text, cmd in buttons:
            ttk.Button(toolbar, text=text, command=cmd).pack(side=tk.LEFT, padx=3)

    def _build_controls(self):
        ctrl = ttk.LabelFrame(self.root, text="Параметри шифрування", padding=8)
        ctrl.pack(fill=tk.X, padx=8, pady=4)
        ctrl.columnconfigure(5, weight=1)

        ttk.Label(ctrl, text="Шифр:").grid(row=0, column=0, padx=4, pady=4, sticky=tk.W)
        self.cipher_var = tk.StringVar(value=list(CIPHERS.keys())[0])
        self.cipher_cb = ttk.Combobox(
            ctrl, textvariable=self.cipher_var, values=list(CIPHERS.keys()), state="readonly", width=18
        )
        self.cipher_cb.grid(row=0, column=1, padx=4, pady=4)

        ttk.Label(ctrl, text="Мова:").grid(row=0, column=2, padx=4, pady=4, sticky=tk.W)
        langs = list(BaseCipher.ALPHABETS.keys())
        self.lang_var = tk.StringVar(value=langs[0])
        self.lang_cb = ttk.Combobox(
            ctrl, textvariable=self.lang_var, values=langs, state="readonly", width=14
        )
        self.lang_cb.grid(row=0, column=3, padx=4, pady=4)

        self.key_frame = ttk.Frame(ctrl)
        self.key_frame.grid(row=0, column=4, columnspan=2, padx=4, pady=4, sticky=tk.W)
        self.key_vars: list[tk.StringVar] = []
        self.cipher_cb.bind("<<ComboboxSelected>>", lambda e: self._update_key_inputs())
        self._update_key_inputs()

        btn_frame = ttk.Frame(ctrl)
        btn_frame.grid(row=2, column=0, columnspan=6, pady=(6, 0), sticky=tk.W)
        ttk.Button(btn_frame, text="Зашифрувати", command=lambda: self.process_text(True)).pack(side=tk.LEFT, padx=4)
        ttk.Button(btn_frame, text="Розшифрувати", command=lambda: self.process_text(False)).pack(side=tk.LEFT, padx=4)
        ttk.Button(btn_frame, text="Перенести результат у ввід", command=self.swap_texts).pack(side=tk.LEFT, padx=4)

    def _update_key_inputs(self):
        for widget in self.key_frame.winfo_children():
            widget.destroy()
        self.key_vars.clear()
        self.key_text_widget = None

        cipher = CIPHERS[self.cipher_var.get()]
        if getattr(cipher, "multiline_key", False):
            self.key_frame.grid(row=1, column=0, columnspan=6, padx=4, pady=(6, 0), sticky=tk.EW)
            header = ttk.Frame(self.key_frame)
            header.pack(fill=tk.X)
            ttk.Label(header, text="Ключ-вірш:").pack(side=tk.LEFT)
            ttk.Button(header, text="Завантажити вірш з файлу...", command=self._load_key_file).pack(side=tk.RIGHT)
            self.key_text_widget = scrolledtext.ScrolledText(self.key_frame, height=4, wrap=tk.WORD)
            self.key_text_widget.pack(fill=tk.X, pady=(4, 0))
        elif hasattr(cipher, "mode_options"):
            self.key_frame.grid(row=1, column=0, columnspan=6, padx=4, pady=(6, 0), sticky=tk.W)
            defaults = ("ABCDEFGH", "12345678")
            for idx, label in enumerate(cipher.key_fields):
                ttk.Label(self.key_frame, text=label).pack(side=tk.LEFT, padx=(4, 2))
                var = tk.StringVar(value=defaults[idx] if idx < len(defaults) else "")
                ttk.Entry(self.key_frame, textvariable=var, width=12).pack(side=tk.LEFT, padx=(0, 8))
                self.key_vars.append(var)

            ttk.Label(self.key_frame, text="Режим:").pack(side=tk.LEFT, padx=(4, 2))
            mode_var = tk.StringVar(value=cipher.mode_options[0])
            ttk.Combobox(
                self.key_frame, textvariable=mode_var, values=cipher.mode_options, state="readonly", width=7
            ).pack(side=tk.LEFT, padx=(0, 4))
            self.key_vars.append(mode_var)
        else:
            self.key_frame.grid(row=0, column=4, columnspan=2, padx=4, pady=4, sticky=tk.W)
            fields = getattr(cipher, "key_fields", ("Ключ:",))
            for label in fields:
                ttk.Label(self.key_frame, text=label).pack(side=tk.LEFT, padx=(4, 2))
                default_val = "3" if fields == ("Ключ:",) else ""
                var = tk.StringVar(value=default_val)
                width = 16 if len(fields) == 1 else 5
                ttk.Entry(self.key_frame, textvariable=var, width=width).pack(side=tk.LEFT, padx=(0, 4))
                self.key_vars.append(var)

    def _load_key_file(self):
        path = filedialog.askopenfilename(filetypes=[("Текстові файли", "*.txt"), ("Усі файли", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.key_text_widget.delete("1.0", tk.END)
            self.key_text_widget.insert("1.0", content)
        except Exception as e:
            messagebox.showerror("Помилка читання", f"Не вдалося відкрити файл ключа:\n{e}")

    def _build_text_areas(self):
        panes = ttk.Frame(self.root, padding=8)
        panes.pack(fill=tk.BOTH, expand=True)

        text_font = ("Segoe UI", 20)

        ttk.Label(panes, text="Вхідні дані:").pack(anchor=tk.W)
        self.input_text = scrolledtext.ScrolledText(panes, height=4, wrap=tk.WORD, font=text_font)
        self.input_text.pack(fill=tk.BOTH, expand=True, pady=(2, 8))

        ttk.Label(panes, text="Результат:").pack(anchor=tk.W)
        self.output_text = scrolledtext.ScrolledText(panes, height=4, wrap=tk.WORD, font=text_font)
        self.output_text.pack(fill=tk.BOTH, expand=True, pady=(2, 0))

    def process_text(self, encrypt: bool):
        cipher = CIPHERS[self.cipher_var.get()]
        data = self.input_text.get("1.0", "end-1c")
        if self.key_text_widget is not None:
            key = self.key_text_widget.get("1.0", "end-1c")
        elif len(self.key_vars) == 1:
            key = self.key_vars[0].get()
        else:
            key = tuple(v.get() for v in self.key_vars)

        lang = self.lang_var.get()

        try:
            result = cipher.encrypt(data, key, lang) if encrypt else cipher.decrypt(data, key, lang)
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", result)
        except ValueError as err:
            messagebox.showerror("Помилка валідації", str(err))

    def swap_texts(self):
        result = self.output_text.get("1.0", "end-1c")
        if result:
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert("1.0", result)
            self.output_text.delete("1.0", tk.END)

    def new_file(self):
        self.current_file = None
        self.input_text.delete("1.0", tk.END)
        self.output_text.delete("1.0", tk.END)

    def open_file(self):
        path = filedialog.askopenfilename(
            filetypes=[("Текстові файли", "*.txt"), ("Усі файли", "*.*")]
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.current_file = path
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert("1.0", content)
            self.output_text.delete("1.0", tk.END)
        except Exception as e:
            messagebox.showerror("Помилка читання", f"Не вдалося відкрити файл:\n{e}")

    def save_file(self):
        content = self.output_text.get("1.0", "end-1c") or self.input_text.get("1.0", "end-1c")
        if not content:
            messagebox.showwarning("Попередження", "Немає даних для збереження.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=os.path.basename(self.current_file) if self.current_file else "result.txt",
            filetypes=[("Текстові файли", "*.txt"), ("Усі файли", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            self.current_file = path
            messagebox.showinfo("Збережено", "Файл успішно збережено.")
        except Exception as e:
            messagebox.showerror("Помилка збереження", f"Не вдалося зберегти файл:\n{e}")

    def print_file(self):
        content = self.output_text.get("1.0", "end-1c") or self.input_text.get("1.0", "end-1c")
        if not content:
            messagebox.showwarning("Попередження", "Немає даних для друку.")
            return

        try:
            with tempfile.NamedTemporaryFile("w", suffix=".txt", encoding="utf-8", delete=False) as tmp:
                tmp.write(content)
                tmp_path = tmp.name

            if sys.platform.startswith("win"):
                os.startfile(tmp_path, "print")
            else:
                subprocess.run(["lp", tmp_path], check=True)
        except Exception as e:
            messagebox.showerror("Помилка друку", f"Не вдалося надіслати на друк:\n{e}")

    def show_about(self):
        messagebox.showinfo(
            "Про розробника",
            "Шифрувалка\n\n"
            "Розробник: ТВ-32 Семенов Максим Михайлович",
        )

    def exit_app(self):
        if messagebox.askokcancel("Вихід", "Вийти з програми?"):
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = CipherApp(root)
    root.mainloop()