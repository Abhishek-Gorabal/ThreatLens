import random
from datetime import datetime, timedelta
from typing import List, Dict, Any
from app.models.alert import TelemetryLog, TelemetrySourceType

BENIGN_INTERNAL_IPS = [
    "10.0.1.15", "10.0.1.22", "10.0.1.45", "10.0.2.10", "10.0.2.55", "192.168.1.101", "192.168.1.105"
]

BENIGN_EXTERNAL_DOMAINS = [
    "www.google.com", "github.com", "update.microsoft.com", "api.github.com", "cdn.jsdelivr.net"
]

def generate_telemetry_batch(
    count: int = 50,
    include_ioc_matches: bool = True,
    target_iocs: List[Dict[str, Any]] = None
) -> List[TelemetryLog]:
    """Generates synthetic enterprise network logs (Zeek conn/dns/http and firewall)."""
    logs: List[TelemetryLog] = []
    now = datetime.utcnow()

    # 1. Normal benign traffic
    for i in range(count):
        delta = timedelta(minutes=random.randint(1, 180), seconds=random.randint(0, 59))
        ts = now - delta
        src_ip = random.choice(BENIGN_INTERNAL_IPS)
        host_name = f"ws-{src_ip.replace('.', '-')}"

        source_type = random.choice([
            TelemetrySourceType.ZEEK_CONN,
            TelemetrySourceType.ZEEK_DNS,
            TelemetrySourceType.FIREWALL,
            TelemetrySourceType.ZEEK_HTTP
        ])

        dst_ip = f"142.250.{random.randint(1, 200)}.{random.randint(1, 254)}"
        domain = random.choice(BENIGN_EXTERNAL_DOMAINS)
        dst_port = 443 if source_type != TelemetrySourceType.ZEEK_DNS else 53

        log = TelemetryLog(
            timestamp=ts,
            source_type=source_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=random.randint(49152, 65535),
            dst_port=dst_port,
            protocol="TCP" if dst_port != 53 else "UDP",
            action="ALLOW",
            domain=domain,
            host_name=host_name,
            bytes_sent=random.randint(500, 15000),
            bytes_received=random.randint(1000, 500000),
            is_simulated=True,
            raw_message=f"ALLOW {src_ip}:{random.randint(1024, 65000)} -> {dst_ip}:{dst_port} {domain}"
        )
        logs.append(log)

    # 2. Correlated malicious traffic (if requested)
    if include_ioc_matches and target_iocs:
        for ioc in target_iocs:
            val = ioc.get("value")
            ioc_type = ioc.get("ioc_type", "ip")

            # Create 2 to 5 matching events for this IOC
            for match_idx in range(random.randint(2, 5)):
                ts = now - timedelta(minutes=random.randint(5, 60))
                victim_ip = random.choice(BENIGN_INTERNAL_IPS)
                host_name = f"ws-{victim_ip.replace('.', '-')}"

                if ioc_type == "ip":
                    log = TelemetryLog(
                        timestamp=ts,
                        source_type=TelemetrySourceType.FIREWALL,
                        src_ip=victim_ip,
                        dst_ip=val,
                        src_port=random.randint(50000, 60000),
                        dst_port=random.choice([22, 80, 443, 8080, 4444]),
                        protocol="TCP",
                        action=random.choice(["ALLOW", "ALERT", "BLOCK"]),
                        host_name=host_name,
                        bytes_sent=random.randint(1200, 8000),
                        bytes_received=random.randint(4000, 16000),
                        is_simulated=True,
                        raw_message=f"SUSPICIOUS_OUTBOUND {victim_ip} -> {val} matched threat intelligence feed"
                    )
                elif ioc_type == "domain":
                    log = TelemetryLog(
                        timestamp=ts,
                        source_type=TelemetrySourceType.ZEEK_DNS,
                        src_ip=victim_ip,
                        dst_ip="10.0.1.1",  # Local DNS Resolver
                        src_port=random.randint(50000, 60000),
                        dst_port=53,
                        protocol="UDP",
                        action="ALERT",
                        domain=val,
                        host_name=host_name,
                        bytes_sent=120,
                        bytes_received=256,
                        is_simulated=True,
                        raw_message=f"DNS_QUERY query='{val}' resolved to external malicious infrastructure"
                    )
                elif ioc_type == "url":
                    log = TelemetryLog(
                        timestamp=ts,
                        source_type=TelemetrySourceType.ZEEK_HTTP,
                        src_ip=victim_ip,
                        dst_ip="185.220.101.5",
                        src_port=random.randint(50000, 60000),
                        dst_port=80,
                        protocol="TCP",
                        action="ALERT",
                        url=val,
                        host_name=host_name,
                        bytes_sent=450,
                        bytes_received=64000,
                        is_simulated=True,
                        raw_message=f"HTTP_GET uri='{val}' suspicious binary download detected"
                    )
                else:  # hash
                    log = TelemetryLog(
                        timestamp=ts,
                        source_type=TelemetrySourceType.ENDPOINT_EDR,
                        src_ip=victim_ip,
                        dst_ip="127.0.0.1",
                        action="ALERT",
                        file_hash=val,
                        host_name=host_name,
                        process_name="powershell.exe",
                        is_simulated=True,
                        raw_message=f"EDR_DETECTION Process spawned suspicious payload with SHA256={val}"
                    )
                logs.append(log)

    return sorted(logs, key=lambda x: x.timestamp, reverse=True)
