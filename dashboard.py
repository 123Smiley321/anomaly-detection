import customtkinter as ctk
import threading
import queue
import socket
import datetime
import os
from detector import scan_once

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class CyberDashboard(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Cyber Security Monitor")
        self.geometry("1400x900")
        self.minsize(1200, 800)
        self.latest_data = {}
        self.threat_history = []

        self.refresh_interval = 30000

        self.dns_queue = queue.Queue()
        self.resolved_cache = {}
        self.resolving_now = set()

        self.build_ui()
        self.refresh_data()

    def resolve_ip_async(self, ip):
        if ip in self.resolved_cache or ip in self.resolving_now:
            return

        self.resolving_now.add(ip)

        def worker():
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                hostname = "Unresolved"

            self.dns_queue.put((ip, hostname))

        threading.Thread(target=worker, daemon=True).start()

    def process_dns_queue(self):
        while not self.dns_queue.empty():
            ip, hostname = self.dns_queue.get()
            self.resolved_cache[ip] = hostname

            if ip in self.resolving_now:
                self.resolving_now.remove(ip)

    def build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(4, weight=1)

        title = ctk.CTkLabel(
            self,
            text="CYBER SECURITY MONITOR",
            font=("Consolas", 28, "bold")
        )
        title.grid(row=0, column=0, columnspan=2, pady=20)

        self.score_frame = ctk.CTkFrame(self, corner_radius=16)
        self.score_frame.grid(
            row=1,
            column=0,
            columnspan=2,
            sticky="ew",
            padx=20,
            pady=10
        )

        self.score_label = ctk.CTkLabel(
            self.score_frame,
            text="Threat Score: --",
            font=("Consolas", 30, "bold")
        )
        self.score_label.pack(pady=15)

        self.risk_label = ctk.CTkLabel(
            self.score_frame,
            text="Risk Level: --",
            font=("Consolas", 22, "bold")
        )
        self.risk_label.pack(pady=5)

        self.trend_frame = ctk.CTkFrame(self, corner_radius=16)
        self.trend_frame.grid(
            row=2,
            column=0,
            columnspan=2,
            sticky="ew",
            padx=20,
            pady=10
        )

        trend_title = ctk.CTkLabel(
            self.trend_frame,
            text="THREAT TREND (LAST 10 SCANS)",
            font=("Consolas", 18, "bold")
        )
        trend_title.pack(pady=10)

        self.trend_bars_frame = ctk.CTkFrame(
            self.trend_frame,
            fg_color="transparent"
        )
        self.trend_bars_frame.pack(pady=10)

        self.network_frame = ctk.CTkFrame(self, corner_radius=16)
        self.network_frame.grid(
            row=3,
            column=0,
            sticky="nsew",
            padx=20,
            pady=10
        )

        self.host_frame = ctk.CTkFrame(self, corner_radius=16)
        self.host_frame.grid(
            row=3,
            column=1,
            sticky="nsew",
            padx=20,
            pady=10
        )

        network_title = ctk.CTkLabel(
            self.network_frame,
            text="NETWORK TELEMETRY",
            font=("Consolas", 20, "bold")
        )
        network_title.pack(pady=10)

        self.network_stats = ctk.CTkLabel(
            self.network_frame,
            text="Loading...",
            font=("Consolas", 16),
            justify="left"
        )
        self.network_stats.pack(pady=10)

        host_title = ctk.CTkLabel(
            self.host_frame,
            text="HOST TELEMETRY",
            font=("Consolas", 20, "bold")
        )
        host_title.pack(pady=10)

        self.host_stats = ctk.CTkLabel(
            self.host_frame,
            text="Loading...",
            font=("Consolas", 16),
            justify="left"
        )
        self.host_stats.pack(pady=10)

        self.alert_frame = ctk.CTkFrame(self, corner_radius=16)
        self.alert_frame.grid(
            row=4,
            column=0,
            sticky="nsew",
            padx=20,
            pady=10
        )

        self.endpoint_frame = ctk.CTkFrame(self, corner_radius=16)
        self.endpoint_frame.grid(
            row=4,
            column=1,
            sticky="nsew",
            padx=20,
            pady=10
        )

        alert_title = ctk.CTkLabel(
            self.alert_frame,
            text="CORRELATION ALERTS",
            font=("Consolas", 20, "bold")
        )
        alert_title.pack(pady=10)

        self.alert_box = ctk.CTkTextbox(
            self.alert_frame,
            font=("Consolas", 14)
        )
        self.alert_box.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        endpoint_title = ctk.CTkLabel(
            self.endpoint_frame,
            text="SUSPICIOUS ENDPOINTS",
            font=("Consolas", 20, "bold")
        )
        endpoint_title.pack(pady=10)

        self.endpoint_box = ctk.CTkTextbox(
            self.endpoint_frame,
            font=("Consolas", 14)
        )
        self.endpoint_box.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        self.status_label = ctk.CTkLabel(
            self,
            text="Initializing...",
            font=("Consolas", 14)
        )
        self.export_button = ctk.CTkButton(
            self,
            text="EXPORT INCIDENT REPORT",
            font=("Consolas", 14, "bold"),
            command=self.export_report,
            height=45,
            width=260
        )
        self.export_button.grid(
            row=5,
            column=0,
            columnspan=2,
            pady=(5, 5)
        )
        
        self.status_label.grid(
            row=6,
            column=0,
            columnspan=2,
            pady=10
        )

    def refresh_data(self):
        self.process_dns_queue()
        threading.Thread(target=self.scan_backend, daemon=True).start()
        self.after(self.refresh_interval, self.refresh_data)

    def scan_backend(self):
        try:
            data = scan_once()
            self.after(0, lambda: self.update_ui(data))
        except Exception as e:
            error_msg = str(e)

            self.after(
                0,
                lambda msg=error_msg: self.status_label.configure(
                    text=f"Scan error: {msg}"
                )
            )

    def update_ui(self, data):
        self.latest_data = data
        score = data.get("threat_score", 0)
        risk = data.get("risk_level", "UNKNOWN")
        self.update_trend(score)

        if score < 35:
            score_color = "#22c55e"
        elif score < 70:
            score_color = "#f59e0b"
        else:
            score_color = "#ef4444"

        self.score_label.configure(
            text=f"Threat Score: {score}/100",
            text_color=score_color
        )

        risk_colors = {
            "LOW": "#22c55e",
            "MEDIUM": "#f59e0b",
            "HIGH": "#ef4444",
            "CRITICAL": "#dc2626"
        }

        self.risk_label.configure(
            text=f"Risk Level: {risk}",
            text_color=risk_colors.get(risk, "white")
        )

        network_text = (
            f"Network anomalies: {data.get('network_count', 0)}\n"
            f"DNS events: {data.get('dns_count', 0)}\n"
            f"HTTP events: {data.get('http_count', 0)}"
        )

        self.network_stats.configure(text=network_text)

        host_text = (
            f"Failed logons: {data.get('failed_logons', 0)}\n"
            f"Host events: {data.get('host_count', 0)}\n"
            f"PowerShell: {data.get('ps_count', 0)}\n"
            f"Processes: {data.get('proc_count', 0)}\n"
            f"FIM alerts: {data.get('fim_count', 0)}\n"
            f"Tasks: {data.get('task_count', 0)}\n"
            f"Registry: {data.get('registry_count', 0)}"
        )

        self.host_stats.configure(text=host_text)

        self.alert_box.delete("1.0", "end")

        alerts = data.get("alerts", [])

        if alerts:
            for alert in alerts:
                self.alert_box.insert("end", f"[!] {alert}\n")
        else:
            self.alert_box.insert(
                "end",
                "No correlated threats detected."
            )

        self.endpoint_box.delete("1.0", "end")

        endpoints = data.get("top_endpoints", {})
        enriched = data.get("enriched", {})

        if endpoints:
            bad_values = {
                "",
                None,
                "Unknown",
                "Unresolved",
                "Resolving..."
            }

            for ip, count in endpoints.items():
                detector_hostname = enriched.get(ip)
                cached = self.resolved_cache.get(ip)

                if detector_hostname not in bad_values:
                    hostname = detector_hostname
                    self.resolved_cache[ip] = detector_hostname

                elif cached not in bad_values:
                    hostname = cached

                else:
                    hostname = "Resolving..."
                    self.resolve_ip_async(ip)

                self.endpoint_box.insert(
                    "end",
                    f"{ip} ({count} hits)\n"
                    f"{hostname}\n\n"
                )
        else:
            self.endpoint_box.insert(
                "end",
                "No suspicious endpoints."
            )

        now = datetime.datetime.now().strftime("%H:%M:%S")

        self.status_label.configure(
            text=f"Last update: {now} | Auto-refresh: ON (30s)"
        )
        
    def export_report(self):
        if not self.latest_data:
            self.status_label.configure(
                text="No data available for export."
            )
            return

        os.makedirs("results", exist_ok=True)

        now = datetime.datetime.now()
        timestamp = now.strftime("%Y-%m-%d_%H-%M-%S")
        incident_id = now.strftime("IR-%Y%m%d-%H%M%S")

        filename = f"results/incident_report_{timestamp}.txt"

        data = self.latest_data

        threat_score = data.get("threat_score", 0)
        risk_level = data.get("risk_level", "UNKNOWN")
        alerts = data.get("alerts", [])
        endpoints = data.get("top_endpoints", {})
        enriched = data.get("enriched", {})

        # Executive summary
        if threat_score >= 70:
            summary = (
                "Current system state indicates elevated security risk. "
                "Immediate analyst review is recommended."
            )
        elif threat_score >= 40:
            summary = (
                "Current system state indicates moderate security risk. "
                "Observed anomalies should be monitored."
            )
        else:
            summary = (
                "Current system state appears stable. "
                "No significant correlated threats detected."
            )

        with open(filename, "w", encoding="utf-8") as f:
            f.write("=" * 70 + "\n")
            f.write("CYBER SECURITY INCIDENT REPORT\n")
            f.write("=" * 70 + "\n\n")

            f.write(f"Incident ID: {incident_id}\n")
            f.write(f"Generated: {now.strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            f.write("EXECUTIVE SUMMARY\n")
            f.write("-" * 35 + "\n")
            f.write(summary + "\n")
            f.write(f"Total correlation alerts: {len(alerts)}\n")
            f.write(f"Total suspicious endpoints: {len(endpoints)}\n\n")

            f.write("THREAT ASSESSMENT\n")
            f.write("-" * 35 + "\n")
            f.write(f"Threat Score: {threat_score}/100\n")
            f.write(f"Risk Level: {risk_level}\n\n")

            f.write("NETWORK TELEMETRY\n")
            f.write("-" * 35 + "\n")
            f.write(f"Network anomalies: {data.get('network_count', 0)}\n")
            f.write(f"DNS events: {data.get('dns_count', 0)}\n")
            f.write(f"HTTP events: {data.get('http_count', 0)}\n\n")

            f.write("HOST TELEMETRY\n")
            f.write("-" * 35 + "\n")
            f.write(f"Failed logons: {data.get('failed_logons', 0)}\n")
            f.write(f"Host events: {data.get('host_count', 0)}\n")
            f.write(f"PowerShell events: {data.get('ps_count', 0)}\n")
            f.write(f"Process alerts: {data.get('proc_count', 0)}\n")
            f.write(f"FIM alerts: {data.get('fim_count', 0)}\n")
            f.write(f"Scheduled task alerts: {data.get('task_count', 0)}\n")
            f.write(f"Registry alerts: {data.get('registry_count', 0)}\n\n")

            f.write("CORRELATION ALERTS\n")
            f.write("-" * 35 + "\n")

            if alerts:
                for alert in alerts:
                    severity = "MEDIUM"

                    if "CRITICAL" in alert.upper():
                        severity = "CRITICAL"
                    elif "LATERAL" in alert.upper():
                        severity = "HIGH"
                    elif "ANOMALY" in alert.upper():
                        severity = "MEDIUM"

                    f.write(f"[{severity}] {alert}\n")
            else:
                f.write("No correlated threats detected.\n")

            f.write("\n")

            f.write("SUSPICIOUS ENDPOINTS\n")
            f.write("-" * 35 + "\n")

            if endpoints:
                for ip, count in endpoints.items():
                    hostname = enriched.get(ip)

                    if not hostname or hostname in ["Unknown", "Unresolved"]:
                        cached = self.resolved_cache.get(ip)

                        if cached in [None, "", "Unresolved", "Unknown"]:
                            hostname = "Reverse DNS unavailable"
                        else:
                            hostname = cached

                    f.write(f"Endpoint: {ip}\n")
                    f.write(f"Hostname: {hostname}\n")
                    f.write(f"Observed hits: {count}\n")
                    f.write("\n")
            else:
                f.write("No suspicious endpoints detected.\n")

            f.write("=" * 70 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 70 + "\n")

        self.status_label.configure(
            text=f"Report exported: {filename}"
        )

    def update_trend(self, score):
        self.threat_history.append(score)

        if len(self.threat_history) > 10:
            self.threat_history.pop(0)

        for widget in self.trend_bars_frame.winfo_children():
            widget.destroy()

        inner = ctk.CTkFrame(
            self.trend_bars_frame,
            fg_color="transparent"
        )
        inner.pack(anchor="center")

        for value in self.threat_history:
            if value < 35:
                color = "#22c55e"
            elif value < 70:
                color = "#f59e0b"
            else:
                color = "#ef4444"

            container = ctk.CTkFrame(
                inner,
                fg_color="transparent"
            )
            container.pack(side="left", padx=8)

            label = ctk.CTkLabel(
                container,
                text=str(value),
                font=("Consolas", 12)
            )
            label.pack()

            bar = ctk.CTkProgressBar(
                container,
                orientation="vertical",
                height=70,
                width=20
            )
            bar.pack(pady=5)

            bar.set(value / 100)
            bar.configure(progress_color=color)
       
if __name__ == "__main__":
    app = CyberDashboard()
    app.mainloop()
