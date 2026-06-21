#!/usr/bin/env python3
"""
SSH Brute-Force Simulation Monitor
---------------------------------
A production-ready simulation of a real-time authentication log monitor.
Detects brute-force attacks based on rapid failure rates per IP address.

Uses only Python built-in libraries (time, random, collections, sys).
No external dependencies, safe for restricted cloud and online sandbox environments.
"""

import time
import random
import sys
from collections import defaultdict, deque

# ------------------------------
# Configuration Constants
# ------------------------------
USERNAME_POOL = ['root', 'admin', 'user1', 'guest', 'test', 'ubuntu', 'pi', 'deploy']
MAX_ATTEMPTS = 30                # Number of simulated authentication attempts to run
SLEEP_INTERVAL = 1.0             # Seconds between each simulated log entry
FAILURE_WINDOW = 10.0            # Sliding window in seconds to check for brute-force
FAILURE_THRESHOLD = 5            # Number of failures within the window to trigger an alert
SUCCESS_PROBABILITY = 0.15       # Probability (0.0-1.0) that an attempt succeeds

# ANSI escape sequences for terminal formatting
COLOR_GREEN = '\033[92m'
COLOR_RED = '\033[91m'
COLOR_YELLOW = '\033[93m'
COLOR_BLINK = '\033[5m'
COLOR_BOLD = '\033[1m'
COLOR_RESET = '\033[0m'

# ------------------------------
# Data Structures
# ------------------------------
# Mapping: IP address -> deque of failure timestamps (for sliding window)
failure_timeline = defaultdict(deque)

# Mapping: IP address -> set of usernames that failed (optional, for summary)
failed_usernames_per_ip = defaultdict(set)

# Set of banned IP addresses (after threshold triggered)
banned_ips = set()

# Track overall statistics for final summary
total_attempts = 0
successful_attempts = 0
failed_attempts = 0
alert_count = 0

# Track authentication records per username: list of (timestamp, IP, success_flag)
# This fulfills the "baseline dictionary layout tracking simulated access
# authentication records mapping mock user handles to tracking timelines."
auth_records = defaultdict(list)

# ------------------------------
# Helper Functions
# ------------------------------
def color_text(text, color_code, blink=False, bold=False):
    """Return text wrapped with ANSI color codes."""
    codes = []
    if bold:
        codes.append(COLOR_BOLD)
    if blink:
        codes.append(COLOR_BLINK)
    if color_code:
        codes.append(color_code)
    codes.append(text)
    codes.append(COLOR_RESET)
    return ''.join(codes)

def is_brute_force(ip):
    """
    Check if the given IP has exceeded the failure threshold within the
    current sliding time window. If so, mark it as banned.
    """
    now = time.time()
    # Remove timestamps older than FAILURE_WINDOW seconds
    timeline = failure_timeline[ip]
    while timeline and (now - timeline[0]) > FAILURE_WINDOW:
        timeline.popleft()
    
    # If count exceeds threshold, trigger alert
    if len(timeline) > FAILURE_THRESHOLD:
        banned_ips.add(ip)
        return True
    return False

def generate_mock_ip():
    """Generate a random private IPv4 address (192.168.x.x)."""
    return f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"

def simulate_authentication():
    """Perform one simulated authentication attempt and return results."""
    ip = generate_mock_ip()
    username = random.choice(USERNAME_POOL)
    success = random.random() < SUCCESS_PROBABILITY
    timestamp = time.time()
    return ip, username, success, timestamp

# ------------------------------
# Main Simulation Loop
# ------------------------------
def main():
    global total_attempts, successful_attempts, failed_attempts, alert_count

    print(color_text("\n" + "="*60, COLOR_YELLOW, bold=True))
    print(color_text("    SSH BRUTE-FORCE SIMULATION MONITOR    ", COLOR_YELLOW, bold=True))
    print(color_text("="*60, COLOR_YELLOW, bold=True))
    print("Monitoring live authentication logs... (Press Ctrl+C to stop)\n")

    try:
        for i in range(MAX_ATTEMPTS):
            # Generate an authentication attempt
            ip, username, success, timestamp = simulate_authentication()
            total_attempts += 1
            local_time = time.strftime("%H:%M:%S", time.localtime(timestamp))

            # Record the attempt in the username timeline
            auth_records[username].append((timestamp, ip, success))

            # If IP is already banned, we still log it but mark as blocked
            if ip in banned_ips:
                # Still record failure if it was a failed attempt (but we don't count it again)
                # But we'll just show a blocked message.
                if success:
                    msg = (f"[{local_time}] {color_text('BLOCKED', COLOR_YELLOW)} "
                           f"Attempt from banned IP {ip} by user {username} "
                           f"{color_text('(would have succeeded)', COLOR_GREEN)}")
                else:
                    msg = (f"[{local_time}] {color_text('BLOCKED', COLOR_YELLOW)} "
                           f"Attempt from banned IP {ip} by user {username} "
                           f"{color_text('(failed)', COLOR_RED)}")
                print(msg)
                continue

            # Handle success/failure
            if success:
                successful_attempts += 1
                # Successful attempts are not counted for brute-force detection
                print(f"[{local_time}] {color_text('SUCCESS - AUTHENTICATED', COLOR_GREEN, bold=True)} "
                      f"User '{username}' from {ip}")
            else:
                failed_attempts += 1
                # Record failure timestamp for this IP
                failure_timeline[ip].append(timestamp)
                failed_usernames_per_ip[ip].add(username)

                # Check for brute-force condition
                if is_brute_force(ip):
                    alert_count += 1
                    # Flashing red alert with blink effect
                    alert_msg = (f"[{local_time}] {color_text('ALERT - BRUTE FORCE THREAT BLOCKED / IP BANNED', COLOR_RED, blink=True, bold=True)} "
                                 f"{ip} exceeded {FAILURE_THRESHOLD} failures in {FAILURE_WINDOW}s")
                    print(alert_msg)
                else:
                    # Normal failure message (yellow)
                    print(f"[{local_time}] {color_text('FAILED', COLOR_YELLOW)} "
                          f"User '{username}' from {ip} (attempt {len(failure_timeline[ip])} failures)")

            # Sleep to simulate real-time log streaming
            time.sleep(SLEEP_INTERVAL)

    except KeyboardInterrupt:
        print("\n\nMonitoring interrupted by user. Generating final summary...\n")

    # ------------------------------
    # Final Summary Report (ASCII Table)
    # ------------------------------
    print(color_text("\n" + "="*60, COLOR_YELLOW, bold=True))
    print(color_text("    FINAL INTRUSION MONITORING SUMMARY    ", COLOR_YELLOW, bold=True))
    print(color_text("="*60, COLOR_YELLOW, bold=True))

    # Overall statistics
    print(f"Total attempts:        {total_attempts}")
    print(f"Successful attempts:   {color_text(str(successful_attempts), COLOR_GREEN)}")
    print(f"Failed attempts:       {color_text(str(failed_attempts), COLOR_RED)}")
    print(f"Brute-force alerts:    {color_text(str(alert_count), COLOR_RED, bold=True)}")
    print(f"Banned IPs:            {len(banned_ips)}")
    if banned_ips:
        print("  " + ", ".join(sorted(banned_ips)))

    # Per-IP summary table
    print("\n" + color_text("IP Address Activity Summary:", COLOR_YELLOW, bold=True))
    print("+" + "-"*20 + "+" + "-"*12 + "+" + "-"*12 + "+" + "-"*10 + "+")
    print(f"| {'IP Address':<20} | {'Failures':<12} | {'Usernames':<12} | {'Status':<10} |")
    print("+" + "-"*20 + "+" + "-"*12 + "+" + "-"*12 + "+" + "-"*10 + "+")

    # Gather all IPs from failure_timeline and also from successful attempts (for completeness)
    all_ips = set(failure_timeline.keys())
    # Also include IPs from auth_records that may have only successes
    for recs in auth_records.values():
        for _, ip, _ in recs:
            if ip not in all_ips:
                all_ips.add(ip)

    for ip in sorted(all_ips):
        fail_count = len(failure_timeline.get(ip, []))
        # Get unique usernames that failed from this IP
        users = failed_usernames_per_ip.get(ip, set())
        user_str = ", ".join(sorted(users)) if users else "-"
        status = "BANNED" if ip in banned_ips else "ACTIVE"
        status_color = COLOR_RED if ip in banned_ips else COLOR_GREEN
        print(f"| {ip:<20} | {fail_count:<12} | {user_str:<12} | {color_text(status, status_color, bold=True):<10} |")

    print("+" + "-"*20 + "+" + "-"*12 + "+" + "-"*12 + "+" + "-"*10 + "+")

    # Per-username timeline summary (baseline dictionary layout)
    print("\n" + color_text("User Authentication Timeline (last 5 entries):", COLOR_YELLOW, bold=True))
    for username, records in auth_records.items():
        if not records:
            continue
        # Show only the most recent 5 entries for brevity
        entries = records[-5:]
        timestamps = [time.strftime("%H:%M:%S", time.localtime(t)) for t, _, _ in entries]
        ips = [ip for _, ip, _ in entries]
        successes = ["✓" if s else "✗" for _, _, s in entries]
        # Build a compact string
        entry_str = ", ".join(f"{ts} {ip} ({s})" for ts, ip, s in zip(timestamps, ips, successes))
        print(f"  {username}: {entry_str}")

    print("\n" + color_text("Monitoring session finished.", COLOR_YELLOW))

if __name__ == "__main__":
    main()