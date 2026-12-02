from __future__ import annotations

import argparse
import json
import socket
import time
from pathlib import Path

import requests

try:
    import psutil
except ImportError:  # pragma: no cover - runtime dependency
    psutil = None


DEFAULT_ENDPOINT = "http://127.0.0.1:5000/predict-behavior"
DEFAULT_INTERVAL = 5.0
DEFAULT_MAX_FILES = 5000
SUSPICIOUS_EXTENSIONS = {
    ".locked",
    ".encrypted",
    ".crypt",
    ".enc",
    ".cry",
    ".wncry",
    ".zepto",
    ".cerber",
    ".locky",
    ".crypted",
    ".cryptolocker",
    ".vault",
    ".petya",
    ".wannacry",
}

# Suspicious process patterns (ransomware-like behavior)
SUSPICIOUS_PROCESS_NAMES = {
    "vssadmin",  # Shadow copy deletion
    "wbadmin",   # Backup deletion
    "bcdedit",   # Boot config modification
    "cipher",    # File encryption tool
    "wevtutil",  # Event log clearing
    "powershell",  # Often used for malicious scripts
    "cmd",       # Command execution
}

# Security tools that ransomware tries to kill
SECURITY_TOOLS = {
    "msmpeng",      # Windows Defender
    "msseces",      # Windows Security Essentials
    "avgui",        # AVG
    "avp",          # Kaspersky
    "nortonsecurity",
    "mcshield",     # McAfee
    "bdagent",      # Bitdefender
    "avastui",      # Avast
}


def default_watch_dirs():
    home = Path.home()
    candidates = [
        home / "Desktop",
        home / "Documents",
        home / "Downloads",
    ]
    return [path for path in candidates if path.exists()]


def snapshot_files(watch_dirs, max_files=DEFAULT_MAX_FILES):
    snapshot = {}
    seen = 0

    for watch_dir in watch_dirs:
        base = Path(watch_dir)
        if not base.exists():
            continue

        for path in base.rglob("*"):
            if seen >= max_files:
                return snapshot

            if not path.is_file():
                continue

            try:
                stat_result = path.stat()
            except OSError:
                continue

            key = str(path)
            snapshot[key] = {
                "mtime": stat_result.st_mtime,
                "size": stat_result.st_size,
                "suffix": path.suffix.lower(),
                "stem_key": f"{path.parent}\\{path.stem.lower()}",
            }
            seen += 1

    return snapshot


def build_file_activity_metrics(previous_snapshot, current_snapshot):
    modified_count = 0
    suspicious_extension_count = 0

    for path, current_state in current_snapshot.items():
        previous_state = previous_snapshot.get(path)
        if previous_state is None:
            modified_count += 1
        elif (
            previous_state["mtime"] != current_state["mtime"]
            or previous_state["size"] != current_state["size"]
        ):
            modified_count += 1

        if current_state["suffix"] in SUSPICIOUS_EXTENSIONS:
            suspicious_extension_count += 1

    previous_by_stem = {
        state["stem_key"]: state["suffix"] for state in previous_snapshot.values()
    }
    current_by_stem = {
        state["stem_key"]: state["suffix"] for state in current_snapshot.values()
    }

    extension_change_count = 0
    for stem_key, current_suffix in current_by_stem.items():
        previous_suffix = previous_by_stem.get(stem_key)
        if previous_suffix is not None and previous_suffix != current_suffix:
            extension_change_count += 1

    extension_change_count += suspicious_extension_count

    return {
        "file_modifications": modified_count,
        "file_extensions_changed": extension_change_count,
    }


def infer_protocol():
    if psutil is None:
        return "unknown"

    try:
        tcp_count = 0
        udp_count = 0
        for connection in psutil.net_connections(kind="inet"):
            connection_type = getattr(connection, "type", None)
            if connection_type == socket.SOCK_DGRAM:
                udp_count += 1
            elif connection_type == socket.SOCK_STREAM:
                tcp_count += 1
        if udp_count > tcp_count:
            return "udp"
        if tcp_count > 0:
            return "tcp"
    except Exception:
        return "unknown"

    return "unknown"


class CloudBehaviorCollector:
    def __init__(self, watch_dirs=None, max_files=DEFAULT_MAX_FILES):
        if psutil is None:
            raise RuntimeError(
                "psutil is required for live telemetry collection. Install it with "
                "`python -m pip install psutil`."
            )

        self.watch_dirs = watch_dirs or default_watch_dirs()
        self.max_files = max_files
        self.previous_network = None
        self.previous_cpu_switches = None
        self.previous_file_snapshot = None
        self.last_sample_time = None
        self.previous_process_snapshot = None
        self.file_modification_history = []  # Track burst patterns

    def prime(self):
        psutil.cpu_percent(interval=None)
        self.previous_network = psutil.net_io_counters()
        self.previous_cpu_switches = psutil.cpu_stats().ctx_switches
        self.previous_file_snapshot = snapshot_files(self.watch_dirs, self.max_files)
        self.previous_process_snapshot = self._snapshot_processes()
        self.last_sample_time = time.time()

    def _snapshot_processes(self):
        """Capture current process state for anomaly detection."""
        processes = {}
        for proc in psutil.process_iter(["pid", "name", "num_threads", "create_time"]):
            try:
                info = proc.info
                processes[info["pid"]] = {
                    "name": (info.get("name") or "").lower(),
                    "threads": info.get("num_threads") or 0,
                    "create_time": info.get("create_time") or 0,
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return processes

    def _detect_suspicious_processes(self, current_processes):
        """Detect ransomware-like process behavior."""
        suspicious_count = 0
        unknown_process_count = 0
        child_process_burst = 0
        security_kill_attempts = 0

        # Check for suspicious process names
        for pid, info in current_processes.items():
            proc_name = info["name"]
            
            # Check against known suspicious patterns
            if any(susp in proc_name for susp in SUSPICIOUS_PROCESS_NAMES):
                suspicious_count += 1
            
            # Check for unknown/random process names (potential obfuscation)
            if len(proc_name) > 12 and proc_name.isalnum() and not proc_name.isalpha():
                unknown_process_count += 1

        # Detect process spawn bursts (rapid child process creation)
        if self.previous_process_snapshot:
            new_pids = set(current_processes.keys()) - set(self.previous_process_snapshot.keys())
            child_process_burst = len(new_pids)

            # Check if security tools were terminated
            prev_security_procs = {
                pid for pid, info in self.previous_process_snapshot.items()
                if any(sec_tool in info["name"] for sec_tool in SECURITY_TOOLS)
            }
            curr_security_procs = {
                pid for pid, info in current_processes.items()
                if any(sec_tool in info["name"] for sec_tool in SECURITY_TOOLS)
            }
            security_kill_attempts = len(prev_security_procs - curr_security_procs)

        return {
            "suspicious_process_score": suspicious_count + unknown_process_count,
            "process_spawn_rate": child_process_burst,
            "security_tool_kill_attempts": security_kill_attempts,
        }

    def _detect_encryption_burst(self, file_metrics):
        """Detect encryption-like file activity patterns."""
        current_mods = file_metrics["file_modifications"]
        current_ext_changes = file_metrics["file_extensions_changed"]
        
        # Track modification history for burst detection
        self.file_modification_history.append(current_mods)
        if len(self.file_modification_history) > 5:  # Keep last 5 samples
            self.file_modification_history.pop(0)

        # Calculate burst score
        avg_mods = sum(self.file_modification_history) / len(self.file_modification_history) if self.file_modification_history else 0
        burst_factor = current_mods / max(avg_mods, 1)

        # Encryption burst indicators
        encryption_burst_score = 0
        if current_ext_changes > 5:  # Many extension changes
            encryption_burst_score += 3
        if burst_factor > 3:  # Sudden spike in file modifications
            encryption_burst_score += 2
        if current_mods > 50:  # High absolute modification count
            encryption_burst_score += 2

        # Extension spread (same extension appearing across many files)
        extension_spread_ratio = current_ext_changes / max(current_mods, 1)

        return {
            "encryption_burst_score": encryption_burst_score,
            "extension_spread_ratio": round(extension_spread_ratio, 4),
        }

    def collect(self):
        current_time = time.time()
        elapsed = max(current_time - self.last_sample_time, 1.0)

        cpu_usage = psutil.cpu_percent(interval=None)
        memory_usage = psutil.virtual_memory().percent
        network = psutil.net_io_counters()
        cpu_switches = psutil.cpu_stats().ctx_switches
        file_snapshot = snapshot_files(self.watch_dirs, self.max_files)
        current_processes = self._snapshot_processes()

        process_count = len(psutil.pids())
        thread_count = 0
        for process in psutil.process_iter(["num_threads"]):
            try:
                thread_count += int(process.info.get("num_threads") or 0)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        file_metrics = build_file_activity_metrics(
            self.previous_file_snapshot,
            file_snapshot,
        )

        # NEW: Detect suspicious process behavior
        process_anomalies = self._detect_suspicious_processes(current_processes)

        # NEW: Detect encryption-like burst patterns
        encryption_indicators = self._detect_encryption_burst(file_metrics)

        # NEW: Detect outbound connection bursts (C2 communication)
        connection_count = 0
        try:
            connection_count = len([c for c in psutil.net_connections(kind="inet") if c.status == "ESTABLISHED"])
        except (psutil.AccessDenied, AttributeError):
            connection_count = 0

        payload = {
            # Original features
            "cpu_usage": round(float(cpu_usage), 4),
            "memory_usage": round(float(memory_usage), 4),
            "file_modifications": int(file_metrics["file_modifications"]),
            "file_extensions_changed": int(file_metrics["file_extensions_changed"]),
            "packets": int(
                (network.packets_sent - self.previous_network.packets_sent)
                + (network.packets_recv - self.previous_network.packets_recv)
            ),
            "flow_duration": round(float(elapsed), 4),
            "bytes_sent": int(network.bytes_sent - self.previous_network.bytes_sent),
            "bytes_received": int(network.bytes_recv - self.previous_network.bytes_recv),
            "process_count": int(process_count),
            "thread_count": int(thread_count),
            "api_calls": int(max(cpu_switches - self.previous_cpu_switches, 0)),
            "protocol": infer_protocol(),
            "source_dataset": f"cloud_agent:{socket.gethostname()}",
            
            # NEW: Cloud-specific ransomware detection features
            "suspicious_process_score": int(process_anomalies["suspicious_process_score"]),
            "encryption_burst_score": int(encryption_indicators["encryption_burst_score"]),
            "process_spawn_rate": int(process_anomalies["process_spawn_rate"]),
            "security_tool_kill_attempts": int(process_anomalies["security_tool_kill_attempts"]),
            "outbound_connection_burst": int(connection_count),
            "extension_spread_ratio": float(encryption_indicators["extension_spread_ratio"]),
        }

        self.previous_network = network
        self.previous_cpu_switches = cpu_switches
        self.previous_file_snapshot = file_snapshot
        self.previous_process_snapshot = current_processes
        self.last_sample_time = current_time

        return payload


def post_payload(endpoint, payload, timeout=10):
    response = requests.post(endpoint, json=payload, timeout=timeout)
    response.raise_for_status()
    return response.json()


def run_agent(endpoint, interval, watch_dirs, max_files, dry_run=False, once=False):
    collector = CloudBehaviorCollector(watch_dirs=watch_dirs, max_files=max_files)
    collector.prime()

    while True:
        time.sleep(interval)
        payload = collector.collect()

        if dry_run:
            print(json.dumps(payload, indent=2))
        else:
            result = post_payload(endpoint, payload)
            print(json.dumps({"payload": payload, "result": result}, indent=2))

        if once:
            break


def build_parser():
    parser = argparse.ArgumentParser(
        description="Continuously collect live system telemetry and send it to the ransomware behavior API."
    )
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="Behavior prediction API endpoint")
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL, help="Sampling interval in seconds")
    parser.add_argument(
        "--watch-dir",
        action="append",
        dest="watch_dirs",
        help="Folder to monitor for file modifications. Repeat to add multiple folders.",
    )
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="Maximum files to scan per cycle")
    parser.add_argument("--dry-run", action="store_true", help="Print payloads locally without sending them")
    parser.add_argument("--once", action="store_true", help="Collect and send only one sample after priming")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    run_agent(
        endpoint=args.endpoint,
        interval=args.interval,
        watch_dirs=args.watch_dirs or default_watch_dirs(),
        max_files=args.max_files,
        dry_run=args.dry_run,
        once=args.once,
    )


if __name__ == "__main__":
    main()
