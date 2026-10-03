"""Live bidirectional flow tracking and CICFlow-style feature accumulation."""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet

FLOW_TIMEOUT_SECONDS = 60
CLEANUP_INTERVAL_SECONDS = 30
IDLE_GAP_SECONDS = 1.0


@dataclass
class FlowStats:
    """Flow statistics returned by FlowTracker.update().
    
    Supports both attribute access (flow_stats.initiator_ip) and
    dictionary-style access (flow_stats.get("initiator_ip")) for
    compatibility with detect.py.
    """
    flow_id: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: int | None = None
    initiator_ip: str | None = None
    total_fwd_packets: int = 0
    total_backward_packets: int = 0
    total_length_fwd_packets: int = 0
    total_length_bwd_packets: int = 0
    flow_bytes_per_sec: float = 0.0
    flow_packets_per_sec: float = 0.0
    fwd_packet_length_mean: float = 0.0
    bwd_packet_length_mean: float = 0.0
    packet_length_mean: float = 0.0
    packet_length_std: float = 0.0
    average_packet_size: float = 0.0
    syn_flag_count: int = 0
    ack_flag_count: int = 0
    rst_flag_count: int = 0
    psh_flag_count: int = 0
    down_up_ratio: float = 0.0
    active_mean_seconds: float = 0.0
    idle_mean_seconds: float = 0.0
    init_win_bytes_forward: int = 0
    flow_duration_seconds: float = 0.0
    # Payload-only sizes (what CICFlowMeter / the training data use). The fields above
    # keep counting whole frames so the existing rules behave exactly as before.
    payload_fwd_bytes: int = 0
    payload_bwd_bytes: int = 0
    payload_bytes_per_sec: float = 0.0
    fwd_payload_mean: float = 0.0
    bwd_payload_mean: float = 0.0
    payload_mean: float = 0.0
    payload_std: float = 0.0

    def get(self, key: str, default=None):
        """Dictionary-style access for compatibility with detect.py."""
        return getattr(self, key, default)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "flow_id": self.flow_id,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "initiator_ip": self.initiator_ip,
            "total_fwd_packets": self.total_fwd_packets,
            "total_backward_packets": self.total_backward_packets,
            "total_length_fwd_packets": self.total_length_fwd_packets,
            "total_length_bwd_packets": self.total_length_bwd_packets,
            "flow_bytes_per_sec": self.flow_bytes_per_sec,
            "flow_packets_per_sec": self.flow_packets_per_sec,
            "fwd_packet_length_mean": self.fwd_packet_length_mean,
            "bwd_packet_length_mean": self.bwd_packet_length_mean,
            "packet_length_mean": self.packet_length_mean,
            "packet_length_std": self.packet_length_std,
            "average_packet_size": self.average_packet_size,
            "syn_flag_count": self.syn_flag_count,
            "ack_flag_count": self.ack_flag_count,
            "rst_flag_count": self.rst_flag_count,
            "psh_flag_count": self.psh_flag_count,
            "down_up_ratio": self.down_up_ratio,
            "active_mean_seconds": self.active_mean_seconds,
            "idle_mean_seconds": self.idle_mean_seconds,
            "init_win_bytes_forward": self.init_win_bytes_forward,
            "flow_duration_seconds": self.flow_duration_seconds,
            "payload_fwd_bytes": self.payload_fwd_bytes,
            "payload_bwd_bytes": self.payload_bwd_bytes,
            "payload_bytes_per_sec": self.payload_bytes_per_sec,
            "fwd_payload_mean": self.fwd_payload_mean,
            "bwd_payload_mean": self.bwd_payload_mean,
            "payload_mean": self.payload_mean,
            "payload_std": self.payload_std,
        }


@dataclass
class _Flow:
    """Internal flow state."""
    start_time: float
    last_seen: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_lengths: list[int] = field(default_factory=list)
    bwd_lengths: list[int] = field(default_factory=list)
    all_lengths: list[int] = field(default_factory=list)
    active_gaps: list[float] = field(default_factory=list)
    idle_gaps: list[float] = field(default_factory=list)
    initiator_ip: str | None = None
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    init_win_bytes_forward: int = 0
    fwd_payload: int = 0
    bwd_payload: int = 0
    payload_sumsq: int = 0
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: int | None = None


class FlowTracker:
    """Thread-safe bidirectional flow tracker."""

    def __init__(self):
        self._flows: dict[tuple, _Flow] = {}
        self._lock = threading.Lock()
        self._last_cleanup = time.time()

    @staticmethod
    def _get_ports(packet: Packet) -> tuple[int, int]:
        if packet.haslayer(TCP):
            return packet[TCP].sport, packet[TCP].dport
        if packet.haslayer(UDP):
            return packet[UDP].sport, packet[UDP].dport
        return 0, 0

    def _make_flow_key(self, packet: Packet) -> tuple:
        ip = packet[IP]
        src_port, dst_port = self._get_ports(packet)
        proto = ip.proto
        endpoint1 = (ip.src, src_port)
        endpoint2 = (ip.dst, dst_port)
        if endpoint1 < endpoint2:
            return (ip.src, src_port, ip.dst, dst_port, proto)
        else:
            return (ip.dst, dst_port, ip.src, src_port, proto)

    @staticmethod
    def _payload_len(packet: Packet) -> int:
        """L4 payload bytes, from the IP header (ignores Ethernet padding)."""
        ip = packet[IP]
        ip_len = int(ip.len) if ip.len else len(ip)  # len==0 happens with segmentation offload
        header = int(ip.ihl or 5) * 4
        if packet.haslayer(TCP):
            header += int(packet[TCP].dataofs or 5) * 4
        elif packet.haslayer(UDP):
            header += 8
        return max(0, ip_len - header)

    @staticmethod
    def _is_tcp_syn(packet: Packet) -> bool:
        if not packet.haslayer(TCP):
            return False
        flags = int(packet[TCP].flags)
        return bool(flags & 0x02) and not bool(flags & 0x10)

    @staticmethod
    def _tcp_flags(packet: Packet) -> tuple[int, int, int, int, int]:
        if not packet.haslayer(TCP):
            return 0, 0, 0, 0, 0
        tcp = packet[TCP]
        flags = int(tcp.flags)
        try:
            window = int(tcp.window)
        except (TypeError, ValueError):
            window = 0
        return (
            int(bool(flags & 0x02)),
            int(bool(flags & 0x10)),
            int(bool(flags & 0x04)),
            int(bool(flags & 0x08)),
            window,
        )

    def _cleanup_expired(self, now: float):
        expired = [k for k, f in self._flows.items() if now - f.last_seen > FLOW_TIMEOUT_SECONDS]
        for key in expired:
            del self._flows[key]

    @staticmethod
    def _mean(values: list[float]) -> float:
        return sum(values) / len(values) if values else 0.0

    @staticmethod
    def _std(values: list[float]) -> float:
        if len(values) < 2:
            return 0.0
        mean = sum(values) / len(values)
        return math.sqrt(sum((x - mean) ** 2 for x in values) / len(values))

    def _to_flow_stats(self, flow: _Flow) -> FlowStats:
        duration = max(flow.last_seen - flow.start_time, 1e-6)
        total_packets = flow.fwd_packets + flow.bwd_packets
        total_bytes = flow.fwd_bytes + flow.bwd_bytes
        all_lengths = [float(x) for x in flow.all_lengths]
        fwd_lengths = [float(x) for x in flow.fwd_lengths]
        bwd_lengths = [float(x) for x in flow.bwd_lengths]
        packet_mean = self._mean(all_lengths)
        
        flow_bytes_per_sec = total_bytes / duration if duration > 0 else 0.0
        flow_packets_per_sec = total_packets / duration if duration > 0 else 0.0
        down_up_ratio = flow.bwd_packets / flow.fwd_packets if flow.fwd_packets > 0 else 0.0
        
        total_payload = flow.fwd_payload + flow.bwd_payload
        payload_mean = total_payload / total_packets if total_packets else 0.0
        if total_packets > 1:
            variance = (flow.payload_sumsq - total_payload ** 2 / total_packets) / (total_packets - 1)
            payload_std = math.sqrt(max(variance, 0.0))
        else:
            payload_std = 0.0

        return FlowStats(
            payload_fwd_bytes=flow.fwd_payload,
            payload_bwd_bytes=flow.bwd_payload,
            payload_bytes_per_sec=total_payload / duration if duration > 0 else 0.0,
            fwd_payload_mean=flow.fwd_payload / flow.fwd_packets if flow.fwd_packets else 0.0,
            bwd_payload_mean=flow.bwd_payload / flow.bwd_packets if flow.bwd_packets else 0.0,
            payload_mean=payload_mean,
            payload_std=payload_std,
            flow_id=f"flow_{id(flow)}",
            source_ip=flow.source_ip,
            source_port=flow.source_port,
            destination_ip=flow.destination_ip,
            destination_port=flow.destination_port,
            protocol=flow.protocol,
            initiator_ip=flow.initiator_ip,
            total_fwd_packets=flow.fwd_packets,
            total_backward_packets=flow.bwd_packets,
            total_length_fwd_packets=flow.fwd_bytes,
            total_length_bwd_packets=flow.bwd_bytes,
            flow_bytes_per_sec=flow_bytes_per_sec,
            flow_packets_per_sec=flow_packets_per_sec,
            fwd_packet_length_mean=self._mean(fwd_lengths),
            bwd_packet_length_mean=self._mean(bwd_lengths),
            packet_length_mean=packet_mean,
            packet_length_std=self._std(all_lengths),
            average_packet_size=packet_mean,
            syn_flag_count=flow.syn_count,
            ack_flag_count=flow.ack_count,
            rst_flag_count=flow.rst_count,
            psh_flag_count=flow.psh_count,
            down_up_ratio=down_up_ratio,
            active_mean_seconds=self._mean(flow.active_gaps),
            idle_mean_seconds=self._mean(flow.idle_gaps),
            init_win_bytes_forward=flow.init_win_bytes_forward,
            flow_duration_seconds=duration,
        )

    def update(self, packet: Packet) -> FlowStats:
        """Update bidirectional flow and return FlowStats object."""
        if not packet.haslayer(IP):
            return FlowStats()
        
        now = time.time()
        packet_size = len(packet)
        payload_size = self._payload_len(packet)
        ip = packet[IP]
        src_port, dst_port = self._get_ports(packet)
        proto = ip.proto
        fwd_key = self._make_flow_key(packet)
        
        with self._lock:
            if now - self._last_cleanup > CLEANUP_INTERVAL_SECONDS:
                self._cleanup_expired(now)
                self._last_cleanup = now
            
            flow = self._flows.get(fwd_key)
            
            if flow is None:
                flow = _Flow(
                    start_time=now,
                    last_seen=now,
                    initiator_ip=ip.src,
                    source_ip=ip.src,
                    source_port=src_port,
                    destination_ip=ip.dst,
                    destination_port=dst_port,
                    protocol=proto,
                )
                self._flows[fwd_key] = flow
            
            is_forward = (ip.src == flow.source_ip and src_port == flow.source_port)
            
            gap = now - flow.last_seen
            if flow.fwd_packets + flow.bwd_packets > 0 and gap > 0:
                (flow.idle_gaps if gap >= IDLE_GAP_SECONDS else flow.active_gaps).append(gap)
            
            if is_forward:
                flow.fwd_packets += 1
                flow.fwd_bytes += packet_size
                flow.fwd_lengths.append(packet_size)
                flow.fwd_payload += payload_size
                if flow.init_win_bytes_forward == 0 and packet.haslayer(TCP):
                    tcp = packet[TCP]
                    flow.init_win_bytes_forward = int(tcp.window)
            else:
                flow.bwd_packets += 1
                flow.bwd_bytes += packet_size
                flow.bwd_lengths.append(packet_size)
                flow.bwd_payload += payload_size
            
            flow.all_lengths.append(packet_size)
            flow.payload_sumsq += payload_size * payload_size
            syn, ack, rst, psh, _ = self._tcp_flags(packet)
            flow.syn_count += syn
            flow.ack_count += ack
            flow.rst_count += rst
            flow.psh_count += psh
            flow.last_seen = now
            
            if self._is_tcp_syn(packet):
                flow.initiator_ip = ip.src
                if flow.init_win_bytes_forward == 0 and packet.haslayer(TCP):
                    tcp = packet[TCP]
                    flow.init_win_bytes_forward = int(tcp.window)
            
            return self._to_flow_stats(flow)

    def active_flow_count(self) -> int:
        with self._lock:
            return len(self._flows)


tracker = FlowTracker()