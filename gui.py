"""Tkinter GUI for the Password Strength Checker."""

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from .analyzer import AnalysisResult, PasswordAnalyzer
from .generator import generate_passphrase, generate_password
from .history import PasswordHistory
from .report import generate_text_report, save_report

RATING_COLORS = {
    "Weak": "#e74c3c",
    "Medium": "#f39c12",
    "Strong": "#27ae60",
    "Very Strong": "#1abc9c",
}


class PasswordStrengthApp:
    """Main application window."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Password Strength Checker")
        self.root.geometry("720x780")
        self.root.minsize(640, 680)
        self.root.configure(bg="#2c3e50")

        self.analyzer = PasswordAnalyzer()
        self.history = PasswordHistory()
        self._show_password = tk.BooleanVar(value=False)
        self._last_result: AnalysisResult | None = None

        self._build_ui()
        self._bind_events()

    def _build_ui(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"), background="#2c3e50", foreground="#ecf0f1")
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10), background="#2c3e50", foreground="#bdc3c7")
        style.configure("Card.TFrame", background="#34495e")
        style.configure("Card.TLabel", background="#34495e", foreground="#ecf0f1", font=("Segoe UI", 10))
        style.configure("CardTitle.TLabel", background="#34495e", foreground="#ecf0f1", font=("Segoe UI", 11, "bold"))
        style.configure("TButton", font=("Segoe UI", 10))
        style.configure("TCheckbutton", background="#34495e", foreground="#ecf0f1")

        header = ttk.Frame(self.root, style="Card.TFrame")
        header.pack(fill=tk.X, padx=16, pady=(16, 8))
        ttk.Label(header, text="Password Strength Checker", style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(
            header,
            text="Analyze, improve, and generate secure passwords",
            style="Subtitle.TLabel",
        ).pack(anchor=tk.W)

        input_frame = ttk.LabelFrame(self.root, text=" Enter Password ", padding=12)
        input_frame.pack(fill=tk.X, padx=16, pady=8)

        entry_row = ttk.Frame(input_frame)
        entry_row.pack(fill=tk.X)

        self.password_var = tk.StringVar()
        self.password_entry = ttk.Entry(entry_row, textvariable=self.password_var, font=("Consolas", 12), show="*")
        self.password_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        ttk.Checkbutton(
            entry_row, text="Show", variable=self._show_password, command=self._toggle_visibility
        ).pack(side=tk.LEFT)

        btn_row = ttk.Frame(input_frame)
        btn_row.pack(fill=tk.X, pady=(10, 0))

        ttk.Button(btn_row, text="Analyze", command=self._analyze).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(btn_row, text="Generate Password", command=self._show_generator).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_row, text="Save Report", command=self._save_report).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_row, text="Clear", command=self._clear).pack(side=tk.LEFT, padx=6)

        score_frame = ttk.LabelFrame(self.root, text=" Strength Overview ", padding=12)
        score_frame.pack(fill=tk.X, padx=16, pady=8)

        self.rating_label = tk.Label(
            score_frame, text="—", font=("Segoe UI", 22, "bold"), bg="#34495e", fg="#95a5a6"
        )
        self.rating_label.pack()

        self.score_var = tk.StringVar(value="Score: —  |  Entropy: — bits  |  Length: —")
        ttk.Label(score_frame, textvariable=self.score_var, style="Card.TLabel").pack(pady=(4, 8))

        self.progress = ttk.Progressbar(score_frame, length=400, mode="determinate", maximum=100)
        self.progress.pack(fill=tk.X)

        self.warning_label = tk.Label(
            score_frame, text="", font=("Segoe UI", 10, "bold"), bg="#34495e", fg="#e74c3c"
        )
        self.warning_label.pack(pady=(6, 0))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=16, pady=(8, 16))

        req_tab = ttk.Frame(notebook, padding=8)
        notebook.add(req_tab, text="Requirements")
        self.req_text = scrolledtext.ScrolledText(req_tab, height=8, font=("Consolas", 10), state=tk.DISABLED)
        self.req_text.pack(fill=tk.BOTH, expand=True)

        suggest_tab = ttk.Frame(notebook, padding=8)
        notebook.add(suggest_tab, text="Suggestions")
        self.suggest_text = scrolledtext.ScrolledText(suggest_tab, height=8, font=("Consolas", 10), state=tk.DISABLED)
        self.suggest_text.pack(fill=tk.BOTH, expand=True)

        attack_tab = ttk.Frame(notebook, padding=8)
        notebook.add(attack_tab, text="Attack Estimates")
        self.attack_text = scrolledtext.ScrolledText(attack_tab, height=8, font=("Consolas", 10), state=tk.DISABLED)
        self.attack_text.pack(fill=tk.BOTH, expand=True)

        history_tab = ttk.Frame(notebook, padding=8)
        notebook.add(history_tab, text="History")
        hist_btn_row = ttk.Frame(history_tab)
        hist_btn_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Button(hist_btn_row, text="Refresh", command=self._refresh_history).pack(side=tk.LEFT)
        ttk.Button(hist_btn_row, text="Clear History", command=self._clear_history).pack(side=tk.LEFT, padx=8)
        self.history_text = scrolledtext.ScrolledText(history_tab, height=8, font=("Consolas", 10), state=tk.DISABLED)
        self.history_text.pack(fill=tk.BOTH, expand=True)

        self._refresh_history()

    def _bind_events(self) -> None:
        self.password_var.trace_add("write", lambda *_: self._analyze())
        self.root.bind("<Return>", lambda _: self._analyze())

    def _toggle_visibility(self) -> None:
        self.password_entry.configure(show="" if self._show_password.get() else "*")

    def _set_text(self, widget: scrolledtext.ScrolledText, content: str) -> None:
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)
        widget.configure(state=tk.DISABLED)

    def _analyze(self) -> None:
        password = self.password_var.get()
        if not password:
            self._reset_display()
            return

        result = self.analyzer.analyze(password)
        self._last_result = result
        comparison = self.history.compare_with_previous(password, result.score)
        self.history.add(password, result.score, result.rating, result.entropy)

        color = RATING_COLORS.get(result.rating, "#95a5a6")
        self.rating_label.configure(text=result.rating, fg=color)
        self.score_var.set(
            f"Score: {result.score}/100  |  Entropy: {result.entropy} bits  |  Length: {result.password_length}"
        )
        self.progress["value"] = result.score

        warning = ""
        if result.is_common:
            warning = "WARNING: Password found in common/leaked list!"
        elif comparison:
            warning = comparison
        self.warning_label.configure(text=warning)

        req_lines = []
        for req in result.requirements:
            icon = "✓" if req.met else "✗"
            req_lines.append(f"  [{icon}] {req.name}")
        if result.pattern_issues:
            req_lines.append("\n  Pattern Issues:")
            for issue in result.pattern_issues:
                req_lines.append(f"    • {issue}")
        self._set_text(self.req_text, "\n".join(req_lines))

        suggest_lines = [f"  {i}. {s}" for i, s in enumerate(result.suggestions, 1)]
        self._set_text(self.suggest_text, "\n".join(suggest_lines))

        attack_labels = {
            "online_throttled": "Online (throttled)",
            "online_unthrottled": "Online (unthrottled)",
            "offline_fast_hash": "Offline (fast hash)",
            "offline_slow_hash": "Offline (slow hash)",
            "offline_bcrypt": "Offline (bcrypt)",
        }
        attack_lines = ["  Brute-Force Estimates:", ""]
        for key, label in attack_labels.items():
            attack_lines.append(f"  {label}: {result.brute_force_estimates.get(key, 'N/A')}")
        attack_lines.extend(["", f"  Dictionary Attack: {result.dictionary_assessment}"])
        self._set_text(self.attack_text, "\n".join(attack_lines))

        self._refresh_history()

    def _reset_display(self) -> None:
        self.rating_label.configure(text="—", fg="#95a5a6")
        self.score_var.set("Score: —  |  Entropy: — bits  |  Length: —")
        self.progress["value"] = 0
        self.warning_label.configure(text="")
        for widget in (self.req_text, self.suggest_text, self.attack_text):
            self._set_text(widget, "")

    def _clear(self) -> None:
        self.password_var.set("")
        self._last_result = None
        self._reset_display()

    def _save_report(self) -> None:
        if not self._last_result:
            messagebox.showinfo("No Analysis", "Analyze a password first before saving a report.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile="password_report.txt",
        )
        if path:
            save_report(self._last_result, path)
            messagebox.showinfo("Report Saved", f"Report saved to:\n{path}")

    def _show_generator(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("Password Generator")
        win.geometry("420x380")
        win.transient(self.root)
        win.grab_set()

        ttk.Label(win, text="Generate a Secure Password", font=("Segoe UI", 12, "bold")).pack(pady=(12, 8))

        opts = ttk.Frame(win, padding=12)
        opts.pack(fill=tk.X)

        length_var = tk.IntVar(value=16)
        ttk.Label(opts, text="Length:").grid(row=0, column=0, sticky=tk.W, pady=4)
        ttk.Spinbox(opts, from_=8, to=64, textvariable=length_var, width=8).grid(row=0, column=1, sticky=tk.W)

        upper_var = tk.BooleanVar(value=True)
        lower_var = tk.BooleanVar(value=True)
        digit_var = tk.BooleanVar(value=True)
        special_var = tk.BooleanVar(value=True)
        passphrase_var = tk.BooleanVar(value=False)

        for i, (var, label) in enumerate([
            (upper_var, "Uppercase (A-Z)"),
            (lower_var, "Lowercase (a-z)"),
            (digit_var, "Digits (0-9)"),
            (special_var, "Special characters"),
            (passphrase_var, "Use passphrase mode"),
        ], start=1):
            ttk.Checkbutton(opts, text=label, variable=var).grid(row=i, column=0, columnspan=2, sticky=tk.W, pady=2)

        result_var = tk.StringVar()
        result_entry = ttk.Entry(win, textvariable=result_var, font=("Consolas", 11), width=46)
        result_entry.pack(padx=12, pady=8)

        def do_generate() -> None:
            try:
                if passphrase_var.get():
                    pwd = generate_passphrase()
                else:
                    pwd = generate_password(
                        length=length_var.get(),
                        use_uppercase=upper_var.get(),
                        use_lowercase=lower_var.get(),
                        use_digits=digit_var.get(),
                        use_special=special_var.get(),
                    )
                result_var.set(pwd)
            except ValueError as exc:
                messagebox.showerror("Error", str(exc))

        def use_password() -> None:
            pwd = result_var.get()
            if pwd:
                self.password_var.set(pwd)
                win.destroy()

        btn_frame = ttk.Frame(win)
        btn_frame.pack(pady=8)
        ttk.Button(btn_frame, text="Generate", command=do_generate).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_frame, text="Use Password", command=use_password).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_frame, text="Close", command=win.destroy).pack(side=tk.LEFT, padx=6)

        do_generate()

    def _refresh_history(self) -> None:
        entries = self.history.get_all()
        if not entries:
            self._set_text(self.history_text, "  No analysis history yet.")
            return
        lines = ["  Recent Analyses (passwords are not stored):\n"]
        for e in entries[:20]:
            lines.append(
                f"  {e.timestamp}  |  {e.rating:12}  |  Score: {e.score:3}  |  "
                f"Entropy: {e.entropy:.1f}  |  Len: {e.length}"
            )
        self._set_text(self.history_text, "\n".join(lines))

    def _clear_history(self) -> None:
        if messagebox.askyesno("Clear History", "Remove all analysis history?"):
            self.history.clear()
            self._refresh_history()


def run_gui() -> None:
    """Launch the Tkinter GUI application."""
    root = tk.Tk()
    PasswordStrengthApp(root)
    root.mainloop()
