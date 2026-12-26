import asyncio
import logging
import subprocess
import re
import socket
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

from app.models.alert import TelemetryLog, TelemetrySourceType, TelemetryDataOrigin
from app.database import get_collection, prepare_mongo_insert_doc
from app.services.correlation_engine import correlation_engine
from app.services.telemetry_broadcaster import telemetry_broadcaster

logger = logging.getLogger("threatlens.live_sensor")

# Common loopback and broadcast addresses to filter out
FILTER_OUT_IPS = {
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "255.255.255.255",
    "*",
    "localhost"
}

def is_valid_external_ip(ip: str) -> bool:
    """Checks if an IP is a valid remote/external target."""
    if not ip or ip in FILTER_OUT_IPS:
        return False
    # Filter 0.0.0.0 or wildcard ports
    if ip.startswith("127.") or ip.startswith("169.254."):
        return False
    return True


class LiveNetworkSensor:
    """Real-World Windows Network Telemetry Sensor.

    Captures live outbound network connections from processes running on the host
    machine (e.g., Chrome, Edge, Python, system services) without requiring
    heavy packet capture drivers or external agents.

    Streams live telemetry directly into ThreatLens ingestion pipeline and
    correlates against live CTI feeds (Feodo Tracker, AbuseIPDB, URLhaus).
    """

    def __init__(self):
        self.is_running = False
        self._task: Optional[asyncio.Task] = None
        self._seen_connections: set = set()
        self.total_captured = 0
        self.total_correlated = 0
        self._cached_pids: Dict[int, str] = {}

    def _get_process_name_for_pid(self, pid: int) -> str:
        """Resolves process name for a Windows PID using tasklist with caching."""
        if pid in self._cached_pids:
            return self._cached_pids[pid]
        try:
            res = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=2
            )
            for line in res.stdout.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 1 and parts[0]:
                    name = parts[0]
                    self._cached_pids[pid] = name
                    return name
        except Exception:
            pass
        fallback = f"pid_{pid}.exe"
        self._cached_pids[pid] = fallback
        return fallback

    def capture_host_connections(self) -> List[Dict[str, Any]]:
        """Parses active established TCP/UDP network connections from Windows netstat."""
        connections: List[Dict[str, Any]] = []
        try:
            res = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                timeout=4
            )
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line or not (line.startswith("TCP") or line.startswith("UDP")):
                    continue

                parts = line.split()
                if len(parts) < 4:
                    continue

                proto = parts[0].upper()
                local_addr = parts[1]
                foreign_addr = parts[2]
                state = parts[3] if proto == "TCP" and len(parts) >= 5 else "ESTABLISHED"
                pid_str = parts[4] if proto == "TCP" and len(parts) >= 5 else (parts[3] if len(parts) >= 4 else "0")

                try:
                    pid = int(pid_str)
                except ValueError:
                    pid = 0

                # Extract foreign IP and port
                if ":" in foreign_addr:
                    # Support IPv4 "1.2.3.4:443" and IPv6 "[::1]:443"
                    f_parts = foreign_addr.rsplit(":", 1)
                    dst_ip = f_parts[0].strip("[]")
                    try:
                        dst_port = int(f_parts[1])
                    except ValueError:
                        dst_port = 0
                else:
                    dst_ip = foreign_addr
                    dst_port = 0

                if not is_valid_external_ip(dst_ip):
                    continue

                # Extract local IP and port
                if ":" in local_addr:
                    l_parts = local_addr.rsplit(":", 1)
                    src_ip = l_parts[0].strip("[]")
                    try:
                        src_port = int(l_parts[1])
                    except ValueError:
                        src_port = 0
                else:
                    src_ip = local_addr
                    src_port = 0

                conn_key = f"{proto}:{src_ip}:{src_port}->{dst_ip}:{dst_port}"
                if conn_key in self._seen_connections:
                    continue

                self._seen_connections.add(conn_key)
                # Keep seen connections buffer bounded
                if len(self._seen_connections) > 5000:
                    self._seen_connections.clear()

                proc_name = self._get_process_name_for_pid(pid) if pid > 0 else "unknown_service.exe"

                connections.append({
                    "protocol": proto,
                    "src_ip": src_ip if is_valid_external_ip(src_ip) else "192.168.1.100",
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "pid": pid,
                    "process_name": proc_name,
                    "action": "ALLOW" if state == "ESTABLISHED" else "CONNECT",
                    "state": state
                })
        except Exception as e:
            logger.warning(f"Error querying host network connections via netstat: {e}")

        return connections

    async def ingest_connection(self, conn_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Ingests a captured host network connection into ThreatLens pipeline."""
        telem_col = get_collection("telemetry")

        is_sim = conn_data.get("is_simulated", False)
        origin = conn_data.get("data_origin", TelemetryDataOrigin.LIVE_CAPTURE)
        default_raw = f"Live host connection to {conn_data['dst_ip']}:{conn_data.get('dst_port')} by {conn_data.get('process_name')}"
        raw_msg = conn_data.get("raw_message", default_raw)

        log = TelemetryLog(
            source_type=TelemetrySourceType.ENDPOINT_EDR,
            src_ip=conn_data["src_ip"],
            dst_ip=conn_data["dst_ip"],
            src_port=conn_data.get("src_port"),
            dst_port=conn_data.get("dst_port"),
            protocol=conn_data.get("protocol", "TCP"),
            action=conn_data.get("action", "ALLOW"),
            host_name=socket.gethostname() or "dell-precision-5530",
            process_name=conn_data.get("process_name", "system"),
            raw_message=raw_msg,
            is_simulated=is_sim,
            data_origin=origin,
            timestamp=datetime.now(timezone.utc)
        )

        doc = prepare_mongo_insert_doc(log.model_dump(by_alias=True))
        insert_res = await telem_col.insert_one(doc)
        log.id = str(insert_res.inserted_id)
        self.total_captured += 1

        # Broadcast live telemetry over SSE
        try:
            broadcast_payload = log.model_dump(mode="json", by_alias=True)
            await telemetry_broadcaster.broadcast(broadcast_payload)
        except Exception:
            pass

        # Correlate live connection against active CTI feeds (Feodo Tracker, AbuseIPDB, OTX)
        try:
            correlated_results = await correlation_engine.process_live_telemetry_event(log)
            if correlated_results:
                self.total_correlated += len(correlated_results)
                top_res = max(correlated_results, key=lambda r: r.risk_score)
                logger.info(
                    f"[LIVE THREAT ALERT] Matched connection {log.src_ip} -> {log.dst_ip} "
                    f"against CTI! Risk Score: {top_res.risk_score:.1f}"
                )
                return top_res.model_dump()
        except Exception as e:
            logger.error(f"Error correlating live telemetry: {e}")

        return None

    async def simulate_live_c2_hit(self, target_ip: Optional[str] = None, malware_name: str = "QakBot") -> Dict[str, Any]:
        """Generates a verified simulated connection to an active botnet C2 to demonstrate end-to-end detection."""
        iocs_col = get_collection("iocs")
        if not target_ip:
            # Pick a known live C2 IP from our database
            c2_ioc = await iocs_col.find_one({"ioc_type": "ip", "severity": "CRITICAL"})
            if c2_ioc:
                target_ip = c2_ioc["value"]
                malware_name = (c2_ioc.get("enrichment") or {}).get("threat_category", malware_name)
            else:
                target_ip = "89.248.165.74"

        conn_data = {
            "protocol": "TCP",
            "src_ip": "192.168.1.105",
            "src_port": 52140,
            "dst_ip": target_ip,
            "dst_port": 443,
            "pid": 4820,
            "process_name": "chrome.exe",
            "action": "ALERT",
            "state": "ESTABLISHED",
            "is_simulated": True,
            "data_origin": TelemetryDataOrigin.SYNTHETIC_SAMPLE,
            "raw_message": f"Simulated test C2 probe to {target_ip}:443 by chrome.exe"
        }
        res = await self.ingest_connection(conn_data)
        return {
            "status": "success",
            "message": f"Injected synthetic test probe to C2 IP {target_ip}",
            "target_c2": target_ip,
            "malware": malware_name,
            "correlation": res
        }

    async def start(self, poll_interval: float = 3.0):
        """Starts background monitoring loop capturing outbound host traffic."""
        if self.is_running:
            logger.warning("LiveNetworkSensor is already active.")
            return
        self.is_running = True
        logger.info(f"LiveNetworkSensor started on host {socket.gethostname()}. Poll interval: {poll_interval}s")

        try:
            while self.is_running:
                conns = self.capture_host_connections()
                for c in conns:
                    await self.ingest_connection(c)
                await asyncio.sleep(poll_interval)
        except asyncio.CancelledError:
            logger.info("LiveNetworkSensor cancelled.")
        finally:
            self.is_running = False

    def stop(self):
        self.is_running = False
        if self._task and not self._task.done():
            self._task.cancel()
        self._task = None


live_sensor = LiveNetworkSensor()
