# ShadowRoot
multi-threaded TCP port scanner (smart_port_scanner.py). 
#!/usr/bin/env python3
# smart_port_scanner.py
# Handwritten-style, readable port scanner for local/lab use only.
# Usage example: python3 smart_port_scanner.py 127.0.0.1 1-1024 --threads 50

import sys
import socket
import threading
import queue
import time

# ---- config / defaults (easy to tweak) ----
TIMEOUT = 0.6       # seconds for socket connect
DEFAULT_THREADS = 30

def parse_ports(spec: str):
    """Accepts '1-100' or '22,80,443' or mixed '1-100,443,8080'."""
    ports = set()
    for part in spec.split(','):
        part = part.strip()
        if '-' in part:
            a,b = part.split('-',1)
            ports.update(range(int(a), int(b)+1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)

def grab_banner(ip, port):
    """Try a short banner grab — careful, don't hang."""
    try:
        s = socket.socket()
        s.settimeout(1.0)
        s.connect((ip, port))
        s.send(b'\r\n')  # poke gently
        data = s.recv(1024)
        s.close()
        return data.strip().decode('utf-8', errors='ignore')
    except Exception:
        return ''

def worker(ip, q, results):
    while True:
        try:
            port = q.get_nowait()
        except queue.Empty:
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        try:
            start = time.time()
            s.connect((ip, port))
            elapsed = time.time() - start
            banner = grab_banner(ip, port)
            results.append((port, elapsed, banner))
        except Exception:
            pass
        finally:
            try: s.close()
            except: pass
            q.task_done()

def human_service_guess(port):
    # simple mapping — add more if you want
    mapping = {22:'ssh', 23:'telnet', 25:'smtp', 53:'dns', 80:'http',
               110:'pop3', 143:'imap', 443:'https', 3306:'mysql', 6379:'redis'}
    return mapping.get(port, '')

def main():
    if len(sys.argv) < 3:
        print("Usage: python3 smart_port_scanner.py <target> <ports> [--threads N]")
        print(" Example: python3 smart_port_scanner.py 127.0.0.1 1-1024 --threads 60")
        sys.exit(1)

    target = sys.argv[1]
    port_spec = sys.argv[2]
    threads = DEFAULT_THREADS
    if '--threads' in sys.argv:
        try:
            threads = int(sys.argv[sys.argv.index('--threads')+1])
        except Exception:
            threads = DEFAULT_THREADS

    ports = parse_ports(port_spec)
    q = queue.Queue()
    for p in ports:
        q.put(p)

    results = []
    thread_list = []
    for _ in range(min(threads, len(ports))):
        t = threading.Thread(target=worker, args=(target, q, results), daemon=True)
        t.start()
        thread_list.append(t)

    try:
        q.join()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(0)

    # sort results by port
    results.sort(key=lambda x: x[0])
    if not results:
        print("No open ports found (or host unreachable).")
        return

    print(f"\nOpen ports on {target}:")
    for port, elapsed, banner in results:
        svc = human_service_guess(port)
        svc_info = f" ({svc})" if svc else ""
        banner_part = f" — banner: {banner}" if banner else ""
        print(f"  {port}{svc_info}  [{elapsed:.2f}s]{banner_part}")

if __name__ == "__main__":
    main()
