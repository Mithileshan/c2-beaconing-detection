#!/usr/bin/env python3
"""
beacon_simulator.py — Simulate C2 HTTP beaconing with configurable jitter.

Models the timing behavior of commodity C2 frameworks (Cobalt Strike, Covenant,
Empire) that parameterise sleep-interval and jitter-factor:

    beacon_interval = base_interval × U(1 - jitter, 1 + jitter)

where U is a uniform random draw. This produces inter-arrival times (IATs)
uniformly distributed over [base*(1-jitter), base*(1+jitter)].

The jitter is the primary evasion mechanism: it defeats IDS/SIEM rules that
look for a fixed inter-arrival time. Detection must therefore model the
*distribution* of IATs, not a single value — see detect_beaconing.py.

Usage:
    python3 beacon_simulator.py --url http://172.21.0.1:8080/beacon
    python3 beacon_simulator.py --url http://172.21.0.1:8080/beacon \\
        --interval 60 --jitter 0.3 --count 20 --log-file beacon.log
    python3 beacon_simulator.py --url http://172.21.0.1:4444/c2 \\
        --interval 30 --jitter 0.15 --payload-size 256 --duration 600
"""
from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False


# ── Beacon logic ─────────────────────────────────────────────────────────────

def _compute_sleep(base: float, jitter: float) -> float:
    """
    Compute the next sleep interval.

    jitter is a fraction (0.0–1.0). A jitter of 0.2 means the actual interval
    is drawn from U[base*0.8, base*1.2] — ±20% of base.

    This is exactly how Cobalt Strike's 'sleep' + 'jitter' parameters work.
    A jitter of 0.0 is a perfect metronome; 0.5 produces intervals spanning
    half to 1.5× the base — much harder to fingerprint statistically.
    """
    low  = base * (1.0 - jitter)
    high = base * (1.0 + jitter)
    return random.uniform(low, high)


def _build_payload(size_bytes: int) -> str:
    """Generate a random alphanumeric payload of the requested byte size."""
    charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choices(charset, k=size_bytes))


# Rotate through realistic-looking user-agent strings so repeated requests
# don't produce an obvious single-UA signature in access logs.
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]


def send_beacon(
    url: str,
    agent_id: str,
    sequence: int,
    payload_size: int,
    session: "requests.Session",
    logger: logging.Logger,
) -> dict:
    """Send one beacon HTTP GET and return a record of the attempt."""
    payload = _build_payload(payload_size) if payload_size > 0 else ""
    params  = {
        "id":  agent_id,
        "seq": sequence,
        "ts":  int(time.time()),
        "d":   payload,     # simulated exfil data or check-in token
    }
    headers = {
        "User-Agent": random.choice(_USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Connection": "keep-alive",
        "Cache-Control": "no-cache",
    }

    record: dict = {
        "sequence":     sequence,
        "agent_id":     agent_id,
        "timestamp":    datetime.now(timezone.utc).isoformat(),
        "epoch":        time.time(),
        "url":          url,
        "payload_size": payload_size,
        "status_code":  None,
        "response_size": 0,
        "success":      False,
        "error":        None,
    }

    try:
        resp = session.get(url, params=params, headers=headers, timeout=10)
        record["status_code"]   = resp.status_code
        record["response_size"] = len(resp.content)
        record["success"]       = True
        logger.info(
            "Beacon #%-3d  HTTP %d  resp=%d bytes",
            sequence, resp.status_code, len(resp.content),
        )
    except requests.exceptions.ConnectionError:
        record["error"] = "connection_refused"
        logger.warning("Beacon #%d  connection refused (listener down?)", sequence)
    except requests.exceptions.Timeout:
        record["error"] = "timeout"
        logger.warning("Beacon #%d  timed out", sequence)
    except requests.RequestException as exc:
        record["error"] = str(exc)
        logger.warning("Beacon #%d  error: %s", sequence, exc)

    return record


# ── CLI ───────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="C2 beaconing simulator — sends periodic HTTP GETs with jitter",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog=(
            "Run alongside a listener (nc -lvnp PORT or Metasploit multi/handler).\n"
            "Structured beacon log is written to stdout; operational log to stderr."
        ),
    )
    p.add_argument("--url",           required=True,    metavar="URL",
                   help="C2 listener URL, e.g. http://172.21.0.1:8080/beacon")
    p.add_argument("--interval",      type=float, default=30.0, metavar="SECS",
                   help="Base beacon interval in seconds")
    p.add_argument("--jitter",        type=float, default=0.15, metavar="FRACTION",
                   help="Jitter as a fraction of interval (0.0=none, 0.5=±50%%)")
    p.add_argument("--count",         type=int,   default=0, metavar="N",
                   help="Number of beacons to send (0 = run forever)")
    p.add_argument("--duration",      type=int,   default=0, metavar="SECS",
                   help="Run for this many seconds (0 = run forever / until --count)")
    p.add_argument("--payload-size",  type=int,   default=64, metavar="BYTES",
                   help="Random payload appended to each request")
    p.add_argument("--agent-id",      default=None, metavar="UUID",
                   help="Fixed agent ID (default: randomly generated)")
    p.add_argument("--log-file",      default=None, metavar="PATH",
                   help="Append structured JSON beacon records to file")
    p.add_argument("--output-json",   action="store_true",
                   help="Print each beacon record as a JSON line to stdout")
    p.add_argument("--log-level",     default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def _setup_logger(level: str) -> logging.Logger:
    logger = logging.getLogger("beacon_simulator")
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

    if not _REQUESTS_OK:
        logger.error("pip install requests")
        sys.exit(1)

    if args.jitter < 0.0 or args.jitter > 1.0:
        logger.error("--jitter must be between 0.0 and 1.0")
        sys.exit(1)

    agent_id = args.agent_id or str(uuid.uuid4())[:8]
    logger.info(
        "Starting beacon  agent=%s  url=%s  interval=%.1fs  jitter=%.0f%%  payload=%dB",
        agent_id, args.url, args.interval, args.jitter * 100, args.payload_size,
    )
    logger.info(
        "Effective interval range: [%.1fs, %.1fs]",
        args.interval * (1 - args.jitter),
        args.interval * (1 + args.jitter),
    )

    log_fh   = open(args.log_file, "a") if args.log_file else None
    session  = requests.Session()
    sequence = 0
    start_ts = time.time()

    try:
        while True:
            sequence += 1
            record = send_beacon(args.url, agent_id, sequence, args.payload_size, session, logger)

            if args.output_json:
                print(json.dumps(record), flush=True)
            if log_fh:
                log_fh.write(json.dumps(record) + "\n")
                log_fh.flush()

            # Termination conditions
            if args.count and sequence >= args.count:
                logger.info("Reached beacon count limit (%d). Stopping.", args.count)
                break
            if args.duration and (time.time() - start_ts) >= args.duration:
                logger.info("Reached duration limit (%ds). Stopping.", args.duration)
                break

            sleep_secs = _compute_sleep(args.interval, args.jitter)
            logger.debug("Sleeping %.2fs until next beacon", sleep_secs)
            time.sleep(sleep_secs)

    except KeyboardInterrupt:
        logger.info("Interrupted after %d beacons.", sequence)
    finally:
        session.close()
        if log_fh:
            log_fh.close()

    logger.info("Done. %d beacons sent.", sequence)


if __name__ == "__main__":
    main()
