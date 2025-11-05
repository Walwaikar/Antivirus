"""
pyav/gui.py — Modern Tkinter (ttkbootstrap) user interface for the antivirus
"""
import threading
import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox
from tkinter import scrolledtext  # ✅ <-- Import the standard ScrolledText
from signatures import SignatureDB
from scanner import scan_paths
from report import generate_report


class AntivirusGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🛡️ GoaCrypt")
        self.root.geometry("800x550")
        self.root.resizable(False, False)
        self.sigdb = SignatureDB("signatures.json")

        # ttkbootstrap theme
        self.style = ttk.Style("superhero")  # Try "cosmo", "superhero", "flatly", etc.

        # Variables
        self.path_var = ttk.StringVar()
        self.status_var = ttk.StringVar(value="Ready")

        # --- Header Section ---
        header = ttk.Frame(self.root, padding=10)
        header.pack(fill=X)

        ttk.Label(
            header, text="⚡GoaCrypt⚡", font=("Times", 25, "bold")
        ).pack(side=TOP, padx=5)
        ttk.Label(header, textvariable=self.status_var, bootstyle=INFO).pack(side=RIGHT, padx=5)

        # --- Scan Path Input ---
        frame_path = ttk.Labelframe(self.root, text="Scan Options", padding=10)
        frame_path.pack(fill=X, padx=10, pady=10)

        ttk.Label(frame_path, text="Select a file or folder to scan:").pack(side=LEFT, padx=5)
        ttk.Entry(frame_path, textvariable=self.path_var, width=50).pack(side=LEFT, padx=5)
        ttk.Button(frame_path, text="Browse", bootstyle=(SECONDARY, OUTLINE), command=self.browse_path).pack(side=LEFT)
        ttk.Button(frame_path, text="Start Scan", bootstyle=SUCCESS, command=self.start_scan).pack(side=LEFT, padx=10)

        # --- Progress bar ---
        self.progress = ttk.Progressbar(self.root, mode="indeterminate", bootstyle=STRIPED)
        self.progress.pack(fill=X, padx=15, pady=10)

        # --- Log output ---
        frame_output = ttk.Labelframe(self.root, text="Scan Results", padding=10)
        frame_output.pack(fill=BOTH, expand=True, padx=10, pady=10)

        # ✅ Use tkinter.scrolledtext instead of ttkbootstrap.ScrolledText
        self.text = scrolledtext.ScrolledText(frame_output, height=20, wrap="word", font=("Consolas", 10))
        self.text.pack(fill=BOTH, expand=True)

        # --- Footer ---
        footer = ttk.Frame(self.root, padding=10)
        footer.pack(fill=X)

        ttk.Button(footer, text="Clear Logs", bootstyle=(DANGER, OUTLINE), command=self.clear_log).pack(side=LEFT)
        ttk.Button(footer, text="Exit", bootstyle=(SECONDARY, OUTLINE), command=self.root.destroy).pack(side=RIGHT)

    def browse_path(self):
        path = filedialog.askdirectory(title="Select Folder to Scan")
        if path:
            self.path_var.set(path)

    def clear_log(self):
        self.text.delete("1.0", "end")
        self.status_var.set("Logs cleared.")

    def start_scan(self):
        path = self.path_var.get().strip()
        if not path:
            messagebox.showwarning("Input Required", "Please select a folder or file to scan.")
            return

        self.text.delete("1.0", "end")
        self.status_var.set("Scanning...")
        self.progress.start(10)

        thread = threading.Thread(target=self.scan_thread, args=(path,), daemon=True)
        thread.start()

    def scan_thread(self, path):
        try:
            results = scan_paths([path], self.sigdb)
            infected = 0

            for r in results:
                line = f"{r.path} -> {r.verdict.upper()} ({r.reason or ''})\n"
                self.text.insert("end", line)
                self.text.see("end")

                if r.verdict == "infected":
                    infected += 1

            generate_report(results)
            self.status_var.set(f"✅ Scan complete. {infected} infected file(s) found.")
        except Exception as e:
            self.status_var.set("❌ Error during scan.")
            messagebox.showerror("Error", str(e))
        finally:
            self.progress.stop()


if __name__ == "__main__":
    root = ttk.Window(themename="superhero")  # You can change theme here
    app = AntivirusGUI(root)
    root.mainloop()
