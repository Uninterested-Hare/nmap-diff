import json
from pathlib import Path
from tkinter import filedialog, messagebox
import customtkinter as ctk

from nmap_diff import build_diff_data, format_markdown, parse_nmap_xml

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class NmapDiffApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Subnet Scan Diff Tracker")
        self.geometry("880x680")
        self.minsize(720, 560)

        self.last_diff: dict | None = None
        self.last_markdown: str = ""

        self._build_ui()

    def _build_ui(self) -> None:
        # Header
        header = ctk.CTkLabel(
            self,
            text="Subnet Scan Diff Tracker",
            font=ctk.CTkFont(size=22, weight="bold"),
        )
        header.pack(anchor="w", padx=20, pady=(18, 4))

        sub = ctk.CTkLabel(
            self,
            text="Select a baseline and current Nmap XML scan, and optionally specify an output file to auto-save.",
            text_color="gray70",
        )
        sub.pack(anchor="w", padx=20, pady=(0, 14))

        # File selection frame
        file_frame = ctk.CTkFrame(self)
        file_frame.pack(fill="x", padx=20, pady=(0, 12))
        file_frame.grid_columnconfigure(1, weight=1)

        # Row 0: Baseline
        ctk.CTkLabel(file_frame, text="Baseline XML:", font=ctk.CTkFont(weight="bold")).grid(
            row=0, column=0, padx=12, pady=(10, 6), sticky="w"
        )
        self.baseline_entry = ctk.CTkEntry(file_frame, placeholder_text="Choose baseline.xml...")
        self.baseline_entry.grid(row=0, column=1, padx=8, pady=(10, 6), sticky="ew")
        ctk.CTkButton(file_frame, text="Browse", width=95, command=self._pick_baseline).grid(
            row=0, column=2, padx=12, pady=(10, 6)
        )

        # Row 1: Current
        ctk.CTkLabel(file_frame, text="Current XML:", font=ctk.CTkFont(weight="bold")).grid(
            row=1, column=0, padx=12, pady=6, sticky="w"
        )
        self.current_entry = ctk.CTkEntry(file_frame, placeholder_text="Choose current.xml...")
        self.current_entry.grid(row=1, column=1, padx=8, pady=6, sticky="ew")
        ctk.CTkButton(file_frame, text="Browse", width=95, command=self._pick_current).grid(
            row=1, column=2, padx=12, pady=6
        )

        # Row 2: Output File (Optional Auto-Save)
        ctk.CTkLabel(file_frame, text="Output File:", font=ctk.CTkFont(weight="bold")).grid(
            row=2, column=0, padx=12, pady=(6, 10), sticky="w"
        )
        self.output_entry = ctk.CTkEntry(
            file_frame, placeholder_text="Optional: choose where to save (.md or .json)..."
        )
        self.output_entry.grid(row=2, column=1, padx=8, pady=(6, 10), sticky="ew")
        ctk.CTkButton(file_frame, text="Save As...", width=95, command=self._pick_output).grid(
            row=2, column=2, padx=12, pady=(6, 10)
        )

        # Action bar
        action_frame = ctk.CTkFrame(self, fg_color="transparent")
        action_frame.pack(fill="x", padx=20, pady=(0, 12))

        self.run_btn = ctk.CTkButton(
            action_frame,
            text="Compare Scans",
            font=ctk.CTkFont(weight="bold"),
            command=self._run_diff,
        )
        self.run_btn.pack(side="left")

        self.status_label = ctk.CTkLabel(action_frame, text="", text_color="gray75")
        self.status_label.pack(side="left", padx=14)

        self.save_md_btn = ctk.CTkButton(
            action_frame,
            text="Save Markdown (.md)",
            state="disabled",
            fg_color="gray30",
            command=self._save_markdown,
        )
        self.save_md_btn.pack(side="right", padx=(8, 0))

        self.save_json_btn = ctk.CTkButton(
            action_frame,
            text="Save JSON (.json)",
            state="disabled",
            fg_color="gray30",
            command=self._save_json,
        )
        self.save_json_btn.pack(side="right")

        # Summary cards
        stats_frame = ctk.CTkFrame(self)
        stats_frame.pack(fill="x", padx=20, pady=(0, 12))
        for i in range(4):
            stats_frame.grid_columnconfigure(i, weight=1)

        self.stat_labels = {}
        cards = [
            ("added_hosts", "Added Hosts"),
            ("removed_hosts", "Removed Hosts"),
            ("port_changes", "Port Changes"),
            ("risk_flags", "Risk Flags"),
        ]
        for idx, (key, title) in enumerate(cards):
            card = ctk.CTkFrame(stats_frame, fg_color="gray20")
            card.grid(row=0, column=idx, padx=8, pady=10, sticky="ew")
            ctk.CTkLabel(card, text=title, text_color="gray70", font=ctk.CTkFont(size=12)).pack(pady=(8, 0))
            val_lbl = ctk.CTkLabel(card, text="-", font=ctk.CTkFont(size=20, weight="bold"))
            val_lbl.pack(pady=(2, 8))
            self.stat_labels[key] = val_lbl

        # Report viewer
        self.report_box = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=13))
        self.report_box.pack(fill="both", expand=True, padx=20, pady=(0, 18))
        self.report_box.insert("1.0", "Select your baseline and current XML files above, then click 'Compare Scans'.")
        self.report_box.configure(state="disabled")

    def _pick_baseline(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Baseline Nmap XML", filetypes=[("XML files", "*.xml"), ("All files", "*.*")]
        )
        if path:
            self.baseline_entry.delete(0, "end")
            self.baseline_entry.insert(0, path)

    def _pick_current(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Current Nmap XML", filetypes=[("XML files", "*.xml"), ("All files", "*.*")]
        )
        if path:
            self.current_entry.delete(0, "end")
            self.current_entry.insert(0, path)

    def _pick_output(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Choose Output Report File",
            defaultextension=".md",
            initialfile="diff_report.md",
            filetypes=[
                ("Markdown files", "*.md"),
                ("JSON files", "*.json"),
                ("Text files", "*.txt"),
                ("All files", "*.*"),
            ],
        )
        if path:
            self.output_entry.delete(0, "end")
            self.output_entry.insert(0, path)

    def _run_diff(self) -> None:
        b_text = self.baseline_entry.get().strip()
        c_text = self.current_entry.get().strip()
        out_text = self.output_entry.get().strip()

        if not b_text or not c_text:
            messagebox.showwarning("Missing Files", "Please select both a baseline XML file and a current XML file.")
            return

        b_path = Path(b_text)
        c_path = Path(c_text)
        if not b_path.exists() or not c_path.exists():
            messagebox.showerror("File Not Found", "One or both selected XML paths do not exist.")
            return

        try:
            diff = build_diff_data(parse_nmap_xml(b_path), parse_nmap_xml(c_path))
            md_report = format_markdown(diff)
        except Exception as exc:
            messagebox.showerror("Parse Error", f"Could not parse Nmap XML:\n{exc}")
            return

        self.last_diff = diff
        self.last_markdown = md_report

        summary = diff["summary"]
        for key, lbl in self.stat_labels.items():
            lbl.configure(text=str(summary[key]))

        self.report_box.configure(state="normal")
        self.report_box.delete("1.0", "end")
        self.report_box.insert("1.0", md_report)
        self.report_box.configure(state="disabled")

        self.save_md_btn.configure(state="normal", fg_color="#1f6aa5")
        self.save_json_btn.configure(state="normal", fg_color="#1f6aa5")

        # Auto-save if an output path was provided
        if out_text:
            out_path = Path(out_text)
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if out_path.suffix.lower() == ".json":
                    out_path.write_text(json.dumps(diff, indent=2) + "\n", encoding="utf-8")
                else:
                    out_path.write_text(md_report, encoding="utf-8")
                self.status_label.configure(text=f"Saved to {out_path.name}", text_color="#6ee7b7")
            except Exception as exc:
                messagebox.showerror("Save Error", f"Comparison succeeded, but saving failed:\n{exc}")
                self.status_label.configure(text="Auto-save failed", text_color="#fca5a5")
        else:
            self.status_label.configure(text="Comparison complete", text_color="gray75")

    def _save_markdown(self) -> None:
        if not self.last_markdown:
            return
        out = filedialog.asksaveasfilename(
            defaultextension=".md",
            initialfile="diff_report.md",
            filetypes=[("Markdown files", "*.md"), ("All files", "*.*")],
        )
        if out:
            Path(out).write_text(self.last_markdown, encoding="utf-8")
            self.status_label.configure(text=f"Saved to {Path(out).name}", text_color="#6ee7b7")

    def _save_json(self) -> None:
        if not self.last_diff:
            return
        out = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile="diff_report.json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if out:
            Path(out).write_text(json.dumps(self.last_diff, indent=2) + "\n", encoding="utf-8")
            self.status_label.configure(text=f"Saved to {Path(out).name}", text_color="#6ee7b7")


if __name__ == "__main__":
    app = NmapDiffApp()
    app.mainloop()
