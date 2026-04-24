#!/usr/bin/env python3
"""
detect_beaconing.py — Statistical C2 beaconing and reverse shell detection.

Reads a tshark CSV export and applies two behavioral detection heuristics:

  1. BEACONING  — Coefficient of Variation (CV = σ/μ) of inter-arrival times.
                  A low CV means connections arrive with suspiciously regular
                  spacing — the defining signature of automated C2 check-ins.

  2. REVERSE SHELL — Long-duration TCP sessions on non-standard ports with
                     characteristically low bytes/second (interactive shells
                     carry only keystrokes and command output, not bulk data).

Statistical basis for CV threshold (see README for full derivation):
  - Perfect periodic beacon (no jitter):   CV ≈ 0.00
  - Real malware with 15% jitter:          CV ≈ 0.09  (typical)
  - Real malware with 30% jitter:          CV ≈ 0.17
  - Heartbeat/keepalive (NTP, DNS):        CV ≈ 0.02–0.05  ← false positive risk
  - Legitimate API polling:                CV ≈ 0.05–0.30
  - Human-initiated browsing:             CV > 0.50
  - Poisson (random) traffic:             CV → 1.00  (exponential IAT distribution)
  Default threshold: CV < 0.30 with ≥ 10 samples.

Usage:
    python3 detect_beaconing.py --csv captures/beacon_traffic.csv
    python3 detect_beaconing.py --csv captures/all_traffic.csv \\
        --cv-threshold 0.25 --min-samples 15 --output report.json
    python3 detect_beaconing.py --csv traffic.csv --trusted-ports 80,443,8080,8443
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# ── Standard ports that are NOT suspicious for reverse shells ─────────────────
# Connections to these ports are excluded from the reverse-shell heuristic.
# Extend this list to match your environment's legitimate service ports.
_DEFAULT_TRUSTED_PORTS = {
    20, 21, 22, 25, 53, 67, 68, 80, 110, 123, 143, 389, 443, 445,
    465, 587, 636, 993, 995, 1080, 1433, 1521, 3306, 3389, 5432,
    5900, 6379, 8080, 8443, 8888, 9090, 9200, 9300, 27017,
}


# ── Statistical core ──────────────────────────────────────────────────────────

def compute_iat_stats(timestamps: list[float]) -> Optional[dict]:
    """
    Compute Inter-Arrival Time statistics for an ordered list of epoch timestamps.

    The Coefficient of Variation (CV) is the key metric:
        CV = σ / μ
    where σ = sample standard deviation, μ = mean of IATs.

    CV is dimensionless, which matters: a beacon with 30s interval and a beacon
    with 300s interval both produce the same CV if they have the same relative
    jitter. This makes CV a universal beaconing discriminator regardless of
    the absolute beacon period.

    Why not use raw standard deviation?
    Because σ alone is scale-dependent. A σ of 5s is "tight" for a 30s beacon
    (CV=0.17) but "loose" for a 6s beacon (CV=0.83). CV normalises this.
    """
    if len(timestamps) < 2:
        return None

    sorted_ts = sorted(timestamps)
    iats      = [sorted_ts[i+1] - sorted_ts[i] for i in range(len(sorted_ts) - 1)]

    # Filter out near-zero IATs caused by retransmissions or duplicate packets
    iats = [t for t in iats if t > 0.001]
    if len(iats) < 2:
        return None

    mean_iat = statistics.mean(iats)
    if mean_iat == 0:
        return None

    std_iat = statistics.stdev(iats)    # sample std dev (divides by N-1)
    cv      = std_iat / mean_iat

    return {
        "sample_count":  len(iats) + 1,   # N events = N-1 intervals
        "iat_count":     len(iats),
        "mean_iat_secs": round(mean_iat, 3),
        "std_iat_secs":  round(std_iat, 3),
        "cv":            round(cv, 4),
        "min_iat_secs":  round(min(iats), 3),
        "max_iat_secs":  round(max(iats), 3),
        "total_duration_secs": round(sorted_ts[-1] - sorted_ts[0], 1),
        "iat_values":    [round(t, 3) for t in iats],
    }


def is_beaconing(stats: dict, cv_threshold: float, min_samples: int) -> bool:
    """
    Return True if the IAT statistics indicate periodic beaconing behavior.

    Two conditions must BOTH be met:
      1. CV < cv_threshold  — the regularity test
      2. sample_count >= min_samples  — the significance test

    The minimum sample count prevents false positives from coincidentally
    regular short bursts. Any traffic can look periodic over 3–4 samples.
    With 10+ samples, the probability of random traffic producing CV < 0.3
    is very low (< 2% for Poisson traffic at that sample size).
    """
    return (
        stats is not None
        and stats["cv"] < cv_threshold
        and stats["sample_count"] >= min_samples
    )


# ── Session analysis ──────────────────────────────────────────────────────────

def analyze_sessions(
    rows: list[dict],
    trusted_ports: set[int],
) -> dict[tuple, dict]:
    """
    Group packets into flows keyed by (src_ip, dst_ip, dst_port) and
    compute per-session statistics: total bytes, duration, bandwidth.
    """
    sessions: dict[tuple, dict] = defaultdict(lambda: {
        "timestamps": [],
        "total_bytes": 0,
        "src_port_set": set(),
    })

    for row in rows:
        try:
            ts       = float(row.get("frame.time_epoch") or row.get("timestamp") or 0)
            src_ip   = row.get("ip.src")   or row.get("src_ip")
            dst_ip   = row.get("ip.dst")   or row.get("dst_ip")
            dst_port = int(row.get("tcp.dstport") or row.get("dst_port") or 0)
            pkt_len  = int(row.get("frame.len")  or row.get("packet_length") or 0)
        except (ValueError, TypeError):
            continue

        if not (src_ip and dst_ip and dst_port and ts):
            continue

        key = (src_ip, dst_ip, dst_port)
        s   = sessions[key]
        s["timestamps"].append(ts)
        s["total_bytes"] += pkt_len
        s["src_port_set"].add(row.get("tcp.srcport", ""))

    # Compute derived fields
    for key, s in sessions.items():
        ts_sorted      = sorted(s["timestamps"])
        duration       = ts_sorted[-1] - ts_sorted[0] if len(ts_sorted) > 1 else 0
        bw             = s["total_bytes"] / duration if duration > 0 else float("inf")
        s["duration_secs"]    = round(duration, 1)
        s["bytes_per_sec"]    = round(bw, 2)
        s["packet_count"]     = len(s["timestamps"])
        s["src_port_set"]     = list(s["src_port_set"])

    return sessions


# ── Detection heuristics ──────────────────────────────────────────────────────

def detect_beaconing_flows(
    sessions: dict,
    cv_threshold: float,
    min_samples: int,
) -> list[dict]:
    """Apply beaconing heuristic to all flows and return flagged ones."""
    alerts = []
    for (src, dst, dport), s in sessions.items():
        stats = compute_iat_stats(s["timestamps"])
        if not is_beaconing(stats, cv_threshold, min_samples):
            continue
        alerts.append({
            "detection_type":    "beaconing",
            "src_ip":            src,
            "dst_ip":            dst,
            "dst_port":          dport,
            "beacon_interval_secs": stats["mean_iat_secs"],
            "cv":                stats["cv"],
            "jitter_estimate_pct": round(stats["cv"] * 100, 1),
            "sample_count":      stats["sample_count"],
            "total_duration_secs": stats["total_duration_secs"],
            "severity":          _beacon_severity(stats["cv"]),
            "iat_stats":         stats,
        })
    alerts.sort(key=lambda a: a["cv"])
    return alerts


def detect_reverse_shells(
    sessions: dict,
    trusted_ports: set[int],
    min_duration_secs: float,
    max_bytes_per_sec: float,
) -> list[dict]:
    """
    Flag long-duration, low-bandwidth sessions on non-standard ports.

    A reverse shell keeps a TCP connection open for the life of the session.
    The attacker sends commands (keystrokes, ~10–200 bytes each) and receives
    output (lines of text, ~50–5000 bytes each). The aggregate bandwidth is
    far below any legitimate bulk transfer protocol (even SCP or rsync idle).

    Typical reverse shell characteristics:
      - Duration: minutes to hours
      - Bandwidth: 1–50 bytes/sec (interactive typing pace)
      - Port: non-standard (4444, 5555, 9999, 1337, etc.)
      - Connection count: 1 (persistent, not repeated short connections)
    """
    alerts = []
    for (src, dst, dport), s in sessions.items():
        if dport in trusted_ports:
            continue
        if s["duration_secs"] < min_duration_secs:
            continue
        if s["bytes_per_sec"] > max_bytes_per_sec:
            continue
        alerts.append({
            "detection_type":  "reverse_shell_candidate",
            "src_ip":          src,
            "dst_ip":          dst,
            "dst_port":        dport,
            "duration_secs":   s["duration_secs"],
            "total_bytes":     s["total_bytes"],
            "bytes_per_sec":   s["bytes_per_sec"],
            "packet_count":    s["packet_count"],
            "severity":        _shell_severity(s["duration_secs"], s["bytes_per_sec"]),
        })
    alerts.sort(key=lambda a: a["duration_secs"], reverse=True)
    return alerts


def _beacon_severity(cv: float) -> str:
    if cv < 0.05:
        return "CRITICAL"   # near-perfect metronome — almost certainly malware
    if cv < 0.12:
        return "HIGH"       # tight jitter, consistent with real C2 tools
    if cv < 0.20:
        return "MEDIUM"
    return "LOW"


def _shell_severity(duration: float, bps: float) -> str:
    if duration > 600 and bps < 10:
        return "CRITICAL"
    if duration > 120 and bps < 50:
        return "HIGH"
    return "MEDIUM"


# ── CSV reader ────────────────────────────────────────────────────────────────

def load_tshark_csv(path: str) -> list[dict]:
    """
    Load a tshark CSV file produced by pcap_to_siem.sh or tshark -T fields.
    Handles both the standard column names (frame.time_epoch, ip.src, etc.)
    and simplified names (timestamp, src_ip, etc.).
    """
    rows = []
    try:
        with open(path, newline="", errors="replace") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                rows.append(row)
    except FileNotFoundError:
        raise SystemExit(f"File not found: {path}")
    return rows


# ── CLI ───────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Statistical C2 beaconing and reverse shell detection",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--csv",          required=True, metavar="PATH",
                   help="tshark CSV file to analyse")
    p.add_argument("--cv-threshold", type=float, default=0.30, metavar="FLOAT",
                   help="CV < threshold triggers a beaconing alert")
    p.add_argument("--min-samples",  type=int,   default=10,   metavar="N",
                   help="Minimum connection count to evaluate a flow")
    p.add_argument("--trusted-ports",metavar="PORTS",
                   default=",".join(str(p) for p in sorted(_DEFAULT_TRUSTED_PORTS)),
                   help="Comma-separated list of ports NOT flagged as reverse shells")
    p.add_argument("--min-duration", type=float, default=60.0, metavar="SECS",
                   help="Min session duration to flag as reverse shell candidate")
    p.add_argument("--max-bps",      type=float, default=100.0, metavar="BPS",
                   help="Max bytes/sec for a session to be flagged as reverse shell")
    p.add_argument("--output",       metavar="PATH",
                   help="Write JSON report to file (default: stdout)")
    p.add_argument("--pretty",       action="store_true",
                   help="Indent JSON output")
    p.add_argument("--log-level",    default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def _setup_logger(level: str) -> logging.Logger:
    logger = logging.getLogger("detect_beaconing")
    logger.setLevel(getattr(logging, level))
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter(
        "%(asctime)s  [%(levelname)-8s]  %(message)s",
        "%Y-%m-%dT%H:%M:%S",
    ))
    logger.addHandler(h)
    return logger


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    args   = _build_parser().parse_args()
    logger = _setup_logger(args.log_level)

    trusted = {int(p.strip()) for p in args.trusted_ports.split(",") if p.strip()}

    logger.info("Loading  %s", args.csv)
    rows = load_tshark_csv(args.csv)
    logger.info("Loaded %d packets", len(rows))

    sessions = analyze_sessions(rows, trusted)
    logger.info("Found %d distinct flows", len(sessions))

    beacon_alerts = detect_beaconing_flows(sessions, args.cv_threshold, args.min_samples)
    shell_alerts  = detect_reverse_shells(sessions, trusted, args.min_duration, args.max_bps)

    report = {
        "analysis_time":      datetime.now(timezone.utc).isoformat(),
        "source_file":        args.csv,
        "packets_analyzed":   len(rows),
        "flows_analyzed":     len(sessions),
        "parameters": {
            "cv_threshold":   args.cv_threshold,
            "min_samples":    args.min_samples,
            "min_duration":   args.min_duration,
            "max_bps":        args.max_bps,
        },
        "summary": {
            "beaconing_alerts":     len(beacon_alerts),
            "reverse_shell_alerts": len(shell_alerts),
            "total_alerts":         len(beacon_alerts) + len(shell_alerts),
        },
        "beaconing_detections":     beacon_alerts,
        "reverse_shell_detections": shell_alerts,
    }

    # Console summary
    if beacon_alerts:
        logger.warning("BEACONING  %d flow(s) detected:", len(beacon_alerts))
        for a in beacon_alerts:
            logger.warning(
                "  [%-8s]  %s → %s:%d  interval=%.1fs  CV=%.3f  n=%d",
                a["severity"], a["src_ip"], a["dst_ip"], a["dst_port"],
                a["beacon_interval_secs"], a["cv"], a["sample_count"],
            )
    else:
        logger.info("No beaconing flows detected (CV threshold: %.2f)", args.cv_threshold)

    if shell_alerts:
        logger.warning("REVERSE SHELL  %d candidate(s) detected:", len(shell_alerts))
        for a in shell_alerts:
            logger.warning(
                "  [%-8s]  %s → %s:%d  duration=%.0fs  bps=%.1f",
                a["severity"], a["src_ip"], a["dst_ip"], a["dst_port"],
                a["duration_secs"], a["bytes_per_sec"],
            )
    else:
        logger.info("No reverse shell candidates detected")

    # Output
    indent = 2 if args.pretty else None
    out    = json.dumps(report, indent=indent)

    if args.output:
        Path(args.output).write_text(out)
        logger.info("Report written to %s", args.output)
    else:
        print(out)


if __name__ == "__main__":
    main()
