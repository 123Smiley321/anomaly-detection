import pandas as pd
import joblib
import os
import time
import subprocess
import socket
from sklearn.preprocessing import LabelEncoder

HTTP_LOG_PATH = r"C:\diploma\data\http.log"
DNS_LOG_PATH = r"C:\diploma\data\dns.log"
LOG_PATH = r"C:\diploma\data\conn.log"
MODEL_PATH = r"C:\diploma\results\final_iso_model.pkl"
SCALER_PATH = r"C:\diploma\results\final_scaler.pkl"


def load_conn_log(log_path):
    with open(log_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    field_line = None

    for line in lines:
        if line.startswith("#fields"):
            field_line = line
            break

    columns = field_line.strip().split("\t")[1:]

    data_lines = [
        line.strip()
        for line in lines
        if not line.startswith("#") and line.strip()
    ]

    parsed_data = [line.split("\t") for line in data_lines]

    df = pd.DataFrame(parsed_data, columns=columns)

    return df

def load_dns_log(log_path):
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        field_line = None

        for line in lines:
            if line.startswith("#fields"):
                field_line = line
                break

        if field_line is None:
            return pd.DataFrame()

        columns = field_line.strip().split("\t")[1:]

        data_lines = [
            line.strip()
            for line in lines
            if not line.startswith("#") and line.strip()
        ]

        parsed_data = [line.split("\t") for line in data_lines]

        df = pd.DataFrame(parsed_data, columns=columns)

        return df

    except Exception:
        return pd.DataFrame()

def load_zeek_log(log_path):
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        field_line = None

        for line in lines:
            if line.startswith("#fields"):
                field_line = line
                break

        if field_line is None:
            return pd.DataFrame()

        columns = field_line.strip().split("\t")[1:]

        data_lines = [
            line.strip()
            for line in lines
            if not line.startswith("#") and line.strip()
        ]

        parsed_data = [line.split("\t") for line in data_lines]

        return pd.DataFrame(parsed_data, columns=columns)

    except Exception:
        return pd.DataFrame()

def prepare_features(df):
    use_columns = [
        "id.orig_p",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
        "missed_bytes",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes"
    ]

    df_model = df[use_columns].copy()

    numeric_columns = [
        "id.orig_p",
        "id.resp_p",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "missed_bytes",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes"
    ]

    for col in numeric_columns:
        df_model[col] = pd.to_numeric(df_model[col], errors="coerce")

    df_model = df_model.fillna(0)

    categorical_columns = [
        "proto",
        "service",
        "conn_state"
    ]

    for col in categorical_columns:
        encoder = LabelEncoder()
        df_model[col] = encoder.fit_transform(df_model[col].astype(str))

    return df_model

def analyze_host_events():
    try:
        ps_command = [
            "powershell",
            "-Command",
            """
            Get-WinEvent -LogName Security -MaxEvents 100 |
            Select-Object Id |
            ConvertTo-Csv -NoTypeInformation
            """
        ]

        result = subprocess.run(
            ps_command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            print("\nHost monitoring failed.")
            return 0, 0

        lines = result.stdout.splitlines()

        event_ids = []

        for line in lines:
            line = line.strip().replace('"', "")

            if line.isdigit():
                event_ids.append(int(line))

        suspicious_ids = {
            4625: "FAILED LOGON",
            4672: "PRIVILEGED LOGON",
            4688: "PROCESS CREATION",
            5379: "CREDENTIAL ACCESS"
        }

        counts = {}

        for eid in event_ids:
            if eid in suspicious_ids:
                counts[eid] = counts.get(eid, 0) + 1

        print("\n=== HOST SECURITY EVENTS ===")

        failed = counts.get(4625, 0)
        privileged = counts.get(4672, 0)
        credential = counts.get(5379, 0)
        process_creation = counts.get(4688, 0)

        print(f"FAILED LOGON: {failed}")
        print(f"PRIVILEGED LOGON: {privileged}")
        print(f"CREDENTIAL ACCESS: {credential}")
        print(f"PROCESS CREATION: {process_creation}")

        host_total = privileged + credential + process_creation

        return failed, host_total

    except Exception as e:
        print(f"\nHost log error: {e}")
        return 0, 0

def analyze_powershell_events():
    try:
        ps_command = [
            "powershell",
            "-Command",
            """
            Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 50 |
            Select-Object Id |
            ConvertTo-Csv -NoTypeInformation
            """
        ]

        result = subprocess.run(
            ps_command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            print("\nPowerShell monitoring failed.")
            return 0

        lines = result.stdout.splitlines()

        event_ids = []

        for line in lines:
            line = line.strip().replace('"', "")

            if line.isdigit():
                event_ids.append(int(line))

        suspicious_ps = {
            4103: "POWERSHELL COMMAND EXECUTION",
            4104: "POWERSHELL SCRIPT BLOCK"
        }

        counts = {}

        for eid in event_ids:
            if eid in suspicious_ps:
                counts[eid] = counts.get(eid, 0) + 1

        print("\n=== POWERSHELL EVENTS ===")

        if not counts:
            print("No suspicious PowerShell events.")
            return 0

        total = 0

        for eid, count in counts.items():
            print(f"{suspicious_ps[eid]}: {count}")
            total += count

        return total

    except Exception as e:
        print(f"\nPowerShell error: {e}")
        return 0

def analyze_scheduled_tasks():
    try:
        ps_command = [
            "powershell",
            "-Command",
            """
            Get-WinEvent -LogName Security -MaxEvents 100 |
            Where-Object {$_.Id -eq 4698} |
            Select-Object Id |
            ConvertTo-Csv -NoTypeInformation
            """
        ]

        result = subprocess.run(
            ps_command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            print("\nScheduled task monitoring failed.")
            return 0

        lines = result.stdout.splitlines()

        count = 0

        for line in lines:
            line = line.strip().replace('"', "")

            if line.isdigit():
                count += 1

        print("\n=== SCHEDULED TASK MONITORING ===")

        if count == 0:
            print("No scheduled task creation events.")
        else:
            print(f"SCHEDULED TASK CREATION: {count}")

        return count

    except Exception as e:
        print(f"\nScheduled task error: {e}")
        return 0

registry_baseline = set()


def analyze_registry_autoruns():
    global registry_baseline

    try:
        ps_command = [
            "powershell",
            "-Command",
            """
            $paths = @(
                'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
                'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'
            )

            $results = @()

            foreach ($path in $paths) {
                if (Test-Path $path) {
                    $props = Get-ItemProperty $path

                    foreach ($prop in $props.PSObject.Properties) {
                        if (
                            $prop.Name -notmatch '^PS'
                        ) {
                            $results += "$($path)|$($prop.Name)|$($prop.Value)"
                        }
                    }
                }
            }

            $results
            """
        ]

        result = subprocess.run(
            ps_command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            print("\nRegistry monitoring failed.")
            return 0

        current_entries = set()

        for line in result.stdout.splitlines():
            line = line.strip()

            if line:
                current_entries.add(line)

        print("\n=== REGISTRY AUTORUN MONITORING ===")

        if not registry_baseline:
            registry_baseline = current_entries
            print("Registry baseline established.")
            return 0

        new_entries = current_entries - registry_baseline

        if not new_entries:
            print("No new autorun entries.")
            return 0

        for entry in list(new_entries)[:10]:
            print(f"[REGISTRY] {entry}")

        registry_baseline = current_entries

        return len(new_entries)

    except Exception as e:
        print(f"\nRegistry monitoring error: {e}")
        return 0

def analyze_processes():
    try:
        ps_command = [
            "powershell",
            "-Command",
            """
            Get-Process |
            Select-Object ProcessName |
            ConvertTo-Csv -NoTypeInformation
            """
        ]

        result = subprocess.run(
            ps_command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            print("\nProcess monitoring failed.")
            return 0

        lines = result.stdout.splitlines()
        processes = []

        for line in lines:
            line = line.strip().replace('"', "")

            if line and line != "ProcessName":
                processes.append(line.lower())

        suspicious_names = [
            "cmd",
            "wscript",
            "cscript",
            "mshta",
            "rundll32",
            "psexec",
            "procdump",
            "mimikatz",
            "nc",
            "netcat"
        ]

        hits = []

        for proc in processes:
            for bad in suspicious_names:
                if proc == bad:
                    hits.append(proc)

        print("\n=== PROCESS MONITORING ===")

        if not hits:
            print("No suspicious processes.")
            return 0

        unique_hits = sorted(set(hits))

        for proc in unique_hits:
            print(f"[PROC] {proc}")

        return len(unique_hits)

    except Exception as e:
        print(f"\nProcess monitoring error: {e}")
        return 0

file_baseline = set()


def analyze_file_integrity():
    global file_baseline

    watch_dirs = [
        os.path.expandvars(r"%USERPROFILE%\Desktop"),
        os.path.expandvars(r"%USERPROFILE%\Downloads"),
        os.path.expandvars(r"%TEMP%"),
        os.path.expandvars(
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
        )
    ]

    suspicious_ext = [
        ".exe",
        ".ps1",
        ".bat",
        ".vbs",
        ".cmd"
    ]

    current_files = set()

    for directory in watch_dirs:
        if not os.path.exists(directory):
            continue

        try:
            for file in os.listdir(directory):
                full_path = os.path.join(directory, file)

                if os.path.isfile(full_path):
                    _, ext = os.path.splitext(file)

                    if ext.lower() in suspicious_ext:
                        current_files.add(full_path)

        except Exception:
            continue

    print("\n=== FILE INTEGRITY MONITORING ===")

    if not file_baseline:
        file_baseline = current_files
        print("Baseline established.")
        return 0

    new_files = current_files - file_baseline

    if not new_files:
        print("No new suspicious files.")
        return 0

    for file in list(new_files)[:10]:
        print(f"[NEW FILE] {file}")

    file_baseline = current_files

    return len(new_files)

def analyze_dns_events():
    df_dns = load_zeek_log(DNS_LOG_PATH)

    print("\n=== DNS EVENTS ===")

    if df_dns.empty:
        print("No DNS events.")
        return 0

    if "query" not in df_dns.columns:
        print("DNS query field missing.")
        return 0

    suspicious_keywords = [
        ".xyz",
        ".top",
        ".click",
        ".ru"
    ]

    suspicious = df_dns[
        df_dns["query"].astype(str).str.contains(
            "|".join(suspicious_keywords),
            case=False,
            na=False
        )
    ]

    unique_queries = df_dns["query"].nunique()

    print(f"Total DNS queries: {len(df_dns)}")
    print(f"Unique domains: {unique_queries}")

    if not suspicious.empty:
        print("\nSuspicious DNS queries:")
        print(suspicious[["query"]].drop_duplicates().head(10))

    return len(suspicious)

def analyze_http_events():
    df_http = load_zeek_log(HTTP_LOG_PATH)

    print("\n=== HTTP EVENTS ===")

    if df_http.empty:
        print("No HTTP events.")
        return 0

    suspicious_methods = ["PUT", "DELETE", "CONNECT", "TRACE"]

    suspicious_hosts = [
        ".xyz",
        ".top",
        ".click"
    ]

    suspicious = pd.DataFrame()

    if "method" in df_http.columns:
        method_hits = df_http[
            df_http["method"].astype(str).isin(suspicious_methods)
        ]
        suspicious = pd.concat([suspicious, method_hits])

    if "host" in df_http.columns:
        host_hits = df_http[
            df_http["host"].astype(str).str.contains(
                "|".join(suspicious_hosts),
                case=False,
                na=False
            )
        ]
        suspicious = pd.concat([suspicious, host_hits])

    total_hosts = df_http["host"].nunique() if "host" in df_http.columns else 0

    print(f"Total HTTP events: {len(df_http)}")
    print(f"Unique hosts: {total_hosts}")

    if not suspicious.empty:
        print("\nSuspicious HTTP activity:")
        cols = [c for c in ["host", "method", "uri"] if c in suspicious.columns]
        print(suspicious[cols].drop_duplicates().head(10))

    return len(suspicious)

def calculate_threat_score(
    network_count,
    host_count,
    ps_count,
    proc_count,
    fim_count,
    dns_count,
    http_count,
    task_count,
    registry_count
):
    score = 0

    task_score = min(task_count * 10, 20)
    network_score = min(network_count * 2, 35)
    host_score = min(host_count * 0.15, 15)
    ps_score = min(ps_count * 2, 25)
    proc_score = min(proc_count * 5, 20)
    fim_score = min(fim_count * 4, 20)
    dns_score = min(dns_count * 8, 15)
    http_score = min(http_count * 8, 15)
    registry_score = min(registry_count * 12, 20)

    score = (
        network_score +
        host_score +
        ps_score +
        proc_score +
        fim_score +
        dns_score +
        http_score +
        task_score +
        registry_score
    )

    score = int(score)

    if score >= 70:
        level = "HIGH"
    elif score >= 35:
        level = "MEDIUM"
    else:
        level = "LOW"

    print("\n=== THREAT ASSESSMENT ===")
    print(f"Threat score: {score}/100")
    print(f"Risk level: {level}")

    return score, level

def correlate_events(
    network_count,
    host_count,
    failed_logons,
    ps_count,
    proc_count,
    fim_count,
    dns_count,
    http_count,
    task_count,
    registry_count
):
    alerts = []
    

    if failed_logons > 10 and network_count > 5:
        alerts.append("BRUTE FORCE INDICATOR")

    if network_count > 5:
        alerts.append("NETWORK ANOMALY CLUSTER")

    if network_count > 5 and ps_count > 3:
        alerts.append("POSSIBLE LATERAL MOVEMENT")

    if network_count > 10 and ps_count > 5 and host_count > 20:
        alerts.append("CRITICAL CORRELATED THREAT")

    if dns_count > 1 and network_count > 5:
        alerts.append("DNS-BASED SUSPICIOUS ACTIVITY")

    if http_count > 1 and ps_count > 2:
        alerts.append("POSSIBLE DOWNLOAD/EXECUTION CHAIN")

    if ps_count > 2 and proc_count > 1:
        alerts.append("SCRIPTED PROCESS ACTIVITY")

    if ps_count > 2 and fim_count > 0:
        alerts.append("PERSISTENCE / SCRIPT DEPLOYMENT INDICATOR")

    if task_count > 0 and ps_count > 2:
        alerts.append("SCHEDULED TASK PERSISTENCE")

    if registry_count > 0 and ps_count > 2:
        alerts.append("REGISTRY PERSISTENCE INDICATOR")

    print("\n=== CORRELATION ENGINE ===")

    if alerts:
        for alert in alerts:
            print(f"[ALERT] {alert}")
    else:
        print("No correlated threats detected.")

    return alerts

def show_top_suspicious_endpoints(df_raw):
    suspicious = df_raw[df_raw["anomaly"] == -1]

    print("\n=== TOP SUSPICIOUS ENDPOINTS ===")

    if suspicious.empty:
        print("No suspicious endpoints.")
        return

    top = suspicious["id.resp_h"].value_counts().head(10)

    for ip, count in top.items():
        print(f"{ip:<20} -> {count} hits")

def enrich_suspicious_endpoints(df_raw):
    suspicious = df_raw[df_raw["anomaly"] == -1]

    print("\n=== ENDPOINT ENRICHMENT ===")

    if suspicious.empty:
        print("No endpoints to enrich.")
        return

    top = suspicious["id.resp_h"].value_counts().head(5)

    for ip in top.index:
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = "Unknown"

        print(f"{ip:<18} -> {hostname}")

def detect_anomalies(model, scaler):

    print("Reading logs...")

    df_raw = load_conn_log(LOG_PATH)
    df_features = prepare_features(df_raw)

    scaled = scaler.transform(df_features)

    predictions = model.predict(scaled)
    scores = model.decision_function(scaled)

    df_raw["anomaly"] = predictions
    raw_anomaly_count = (df_raw["anomaly"] == -1).sum()
    df_raw["score"] = scores

    benign_filters = (
        ((df_raw["proto"] == "udp") & (df_raw["service"] == "ntp")) |
        ((df_raw["id.resp_h"] == "239.255.255.250")) |
        ((df_raw["id.resp_h"] == "224.0.0.251")) |
        ((df_raw["id.resp_h"].astype(str).str.contains("ff02::", na=False)))
    )

    df_raw.loc[benign_filters, "anomaly"] = 1

    def get_severity(score):
        if score < -0.10:
            return "HIGH"
        elif score < -0.03:
            return "MEDIUM"
        else:
            return "LOW"

    df_raw["severity"] = df_raw["score"].apply(get_severity)

    anomaly_count = (df_raw["anomaly"] == -1).sum()
    refinement = 0

    if raw_anomaly_count > 0:
        refinement = ((raw_anomaly_count - anomaly_count) / raw_anomaly_count) * 100

    print("\n=== DETECTION RESULTS ===")
    print(f"Total events: {len(df_raw)}")
    print(f"Anomalies detected: {anomaly_count}")

    print("\n=== SIGNAL QUALITY ===")
    print(f"Raw anomalies: {raw_anomaly_count}")
    print(f"Filtered alerts: {anomaly_count}")
    print(f"Signal refinement: {refinement:.1f}%")

    suspicious = df_raw[df_raw["anomaly"] == -1]

    os.makedirs(r"C:\diploma\results", exist_ok=True)

    if not suspicious.empty:
        suspicious[
            [
                "id.orig_h",
                "id.orig_p",
                "id.resp_h",
                "id.resp_p",
                "proto",
                "service",
                "severity",
                "score"
            ]
        ].to_csv(
            r"C:\diploma\results\alerts.csv",
            index=False,
            sep=";",
            encoding="utf-8-sig"
        )

    print("\nAlerts saved to C:\\diploma\\results\\alerts.csv")

    if not suspicious.empty:
        print("\n=== SUSPICIOUS CONNECTIONS ===")
        print(
            suspicious[
                [
                    "id.orig_h",
                    "id.orig_p",
                    "id.resp_h",
                    "id.resp_p",
                    "proto",
                    "service",
                    "severity",
                    "score"
                ]
            ].head(20)
        )

    return anomaly_count, df_raw

def scan_once():
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    df_raw = load_conn_log(LOG_PATH)
    df_features = prepare_features(df_raw)

    scaled = scaler.transform(df_features)

    predictions = model.predict(scaled)
    scores = model.decision_function(scaled)

    df_raw["anomaly"] = predictions
    df_raw["score"] = scores

    benign_filters = (
        ((df_raw["proto"] == "udp") & (df_raw["service"] == "ntp")) |
        ((df_raw["id.resp_h"] == "239.255.255.250")) |
        ((df_raw["id.resp_h"] == "224.0.0.251")) |
        ((df_raw["id.resp_h"].astype(str).str.contains("ff02::", na=False)))
    )

    df_raw.loc[benign_filters, "anomaly"] = 1

    suspicious = df_raw[df_raw["anomaly"] == -1]
    network_count = len(suspicious)

    failed_logons, host_count = analyze_host_events()
    ps_count = analyze_powershell_events()
    task_count = analyze_scheduled_tasks()
    registry_count = analyze_registry_autoruns()
    proc_count = analyze_processes()
    fim_count = analyze_file_integrity()
    dns_count = analyze_dns_events()
    http_count = analyze_http_events()

    threat_score, risk_level = calculate_threat_score(
        network_count,
        host_count,
        ps_count,
        proc_count,
        fim_count,
        dns_count,
        http_count,
        task_count,
        registry_count
    )

    alerts = correlate_events(
        network_count,
        host_count,
        failed_logons,
        ps_count,
        proc_count,
        fim_count,
        dns_count,
        http_count,
        task_count,
        registry_count
    )

    top_endpoints = (
        suspicious["id.resp_h"]
        .value_counts()
        .head(8)
        .to_dict()
    )

    enriched = {}

    for ip in top_endpoints:
        enriched[ip] = "Unresolved"
        
    return {
        "network_count": network_count,
        "failed_logons": failed_logons,
        "host_count": host_count,
        "ps_count": ps_count,
        "task_count": task_count,
        "registry_count": registry_count,
        "proc_count": proc_count,
        "fim_count": fim_count,
        "dns_count": dns_count,
        "http_count": http_count,
        "threat_score": threat_score,
        "risk_level": risk_level,
        "alerts": alerts,
        "top_endpoints": top_endpoints,
        "enriched": enriched
    }

if __name__ == "__main__":
    print("=== REAL-TIME NETWORK MONITOR STARTED ===")

    previous_count = None

    print("Loading model...")
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    while True:
        try:
            current_count, df_raw = detect_anomalies(model, scaler)

            failed_logons, host_count = analyze_host_events()
            ps_count = analyze_powershell_events()
            task_count = analyze_scheduled_tasks()
            registry_count = analyze_registry_autoruns()
            proc_count = analyze_processes()
            fim_count = analyze_file_integrity()
            dns_count = analyze_dns_events()
            http_count = analyze_http_events()

            threat_score, risk_level = calculate_threat_score(
                current_count,
                host_count,
                ps_count,
                proc_count,
                fim_count,
                dns_count,
                http_count,
                task_count,
                registry_count
            )

            correlate_events(
                current_count,
                host_count,
                failed_logons,
                ps_count,
                proc_count,
                fim_count,
                dns_count,
                http_count,
                task_count,
                registry_count
            )

            show_top_suspicious_endpoints(df_raw)
            enrich_suspicious_endpoints(df_raw)

            if previous_count is None:
                print(
                    f"\nInitial state: "
                    f"network={current_count}, "
                    f"host={host_count}, "
                    f"powershell={ps_count}, "
                    f"dns={dns_count}, "
                    f"http={http_count}"
                )
            elif current_count != previous_count:
                print(
                    f"\nALERT: network anomalies changed "
                    f"({previous_count} -> {current_count})"
                )

            previous_count = current_count

            print("\nNext scan in 30 seconds...\n")
            time.sleep(30)

        except KeyboardInterrupt:
            print("\nMonitoring stopped by user.")
            break

        except Exception as e:
            print(f"\nRuntime error: {e}")
            time.sleep(10)
