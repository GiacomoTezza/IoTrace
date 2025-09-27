#!/usr/bin/env python3
"""
test_runner.py
Enhanced scalability and evaluation testing for IoTrace system.

This script performs comprehensive testing of the IoTrace docker-compose system
including baseline functional tests, connection ramp tests, and sustained load tests.

Requirements:
  pip install paho-mqtt pymongo cryptography matplotlib seaborn numpy

Design notes:
- Tests the actual MQTT protocol and message format used by IoTrace
- Generates properly signed SBOM payloads matching the tracelet implementation
- Supports running tests with zero tracelets to avoid interference
- Provides comprehensive metrics and visualization
"""

import os
import sys
import time
import uuid
import json
import argparse
import subprocess
import threading
import random
import base64
import hashlib
from queue import Queue, Empty
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median, mean, quantiles
import csv

# third-party
try:
    import paho.mqtt.client as mqtt
    from pymongo import MongoClient
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.backends import default_backend
    import matplotlib.pyplot as plt
    import seaborn as sns
    import numpy as np
except Exception as e:
    print("Missing packages. Run: pip install paho-mqtt pymongo cryptography matplotlib seaborn numpy")
    raise

# ----------------- CONFIGURATION DEFAULTS -----------------
DEFAULT_CERT_PARENT = "./deamon/certs"
DEFAULT_RUN_SH = "./run.sh"
MQTT_BROKER_HOST = "localhost"
MQTT_BROKER_PORT = 8883
MQTT_TOPIC_BASE = "/device/sbom/"
MONGO_DB = "iotrace"
DOCKER_SERVICES_TO_SAMPLE = ["sbom-emqx", "sbom-mongo", "sbom-aggregator"]
DOCKER_COMPOSE_CMD = "docker compose"
SAMPLE_SBOM_DIR = "./deamon/sample_sboms"
# ---------------------------------------------------------

stop_event = threading.Event()

def run_cmd(cmd, env=None, check=True):
    print(f"[cmd] {cmd}")
    envp = os.environ.copy()
    if env:
        envp.update(env)
    res = subprocess.run(cmd, shell=True, env=envp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0 and check:
        print("Command failed stdout:\n", res.stdout)
        print("Command failed stderr:\n", res.stderr)
        raise RuntimeError(f"Command failed: {cmd}")
    return res

def wait_for_aggregator_health(url="https://localhost:3000/api/health", timeout=90):
    t0 = time.time()
    print("[wait] waiting for aggregator health:", url)
    while time.time() - t0 < timeout:
        try:
            r = subprocess.run(f"curl -s -k -f {url} >/dev/null 2>&1 || true", shell=True)
            if r.returncode == 0:
                print("[wait] aggregator healthy")
                return True
        except Exception:
            pass
        time.sleep(2)
    print("[wait] aggregator health check timed out")
    return False

def sample_docker_stats(services, out_q, interval=2):
    """Periodically sample docker stats for monitoring resource usage."""
    fmt = '"{{.Name}},{{.CPUPerc}},{{.MemUsage}}"'
    while not stop_event.is_set():
        t = time.time()
        for s in services:
            try:
                cmd = f"docker stats --no-stream --format {fmt} {s}"
                out = subprocess.check_output(cmd, shell=True).decode().strip()
                if out:
                    name, cpu, mem = out.split(",", 2)
                    out_q.put({"ts": t, "service": name, "cpu": cpu.strip(), "mem": mem.strip()})
                else:
                    out_q.put({"ts": t, "service": s, "cpu": None, "mem": None})
            except subprocess.CalledProcessError:
                out_q.put({"ts": t, "service": s, "cpu": None, "mem": None})
            except Exception as e:
                out_q.put({"ts": t, "service": s, "cpu": None, "mem": None, "err": str(e)})
        time.sleep(interval)

def find_client_cert_for_device(cert_parent_dir, device_dirname):
    """Find certificate files for a device."""
    dev_dir = os.path.join(cert_parent_dir, device_dirname)
    if not os.path.isdir(dev_dir):
        return None
    
    cert_file = os.path.join(dev_dir, "device-fullchain.crt")
    key_file = os.path.join(dev_dir, "device-key.pem")
    ca_file = os.path.join(dev_dir, "ca.crt")
    
    if os.path.exists(cert_file) and os.path.exists(key_file) and os.path.exists(ca_file):
        return (cert_file, key_file, ca_file)
    return None

def load_sample_sbom():
    """Load a random sample SBOM for testing."""
    sbom_dir = Path(SAMPLE_SBOM_DIR)
    if not sbom_dir.exists():
        raise FileNotFoundError(f"Sample SBOM directory not found: {SAMPLE_SBOM_DIR}")
    
    sbom_files = list(sbom_dir.glob("**/*.json"))
    if not sbom_files:
        raise FileNotFoundError(f"No SBOM files found in {SAMPLE_SBOM_DIR}")
    
    sbom_file = random.choice(sbom_files)
    with open(sbom_file, 'r') as f:
        return json.load(f)

def canonicalize_json(obj):
    """Canonicalize JSON matching the aggregator's json-stable-stringify."""
    return json.dumps(obj, separators=(',', ':'), sort_keys=True, ensure_ascii=False).encode('utf-8')

def sign_sbom(sbom_dict, cert_file, key_file):
    """Sign an SBOM payload matching the tracelet implementation."""
    # Add metadata (matching tracelet signer.py)
    meta = {
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "nonce": str(uuid.uuid4())
    }
    
    sbom = dict(sbom_dict)
    sbom_metadata = sbom.get("metadata", {})
    sbom_metadata.update(meta)
    sbom["metadata"] = sbom_metadata
    
    # Canonicalize
    sbom_bytes = canonicalize_json(sbom)
    
    # Load private key
    with open(key_file, "rb") as key_f:
        private_key = serialization.load_pem_private_key(
            key_f.read(),
            password=None,
            backend=default_backend()
        )
    
    # Sign with PKCS#1 v1.5 + SHA256
    signature = private_key.sign(
        sbom_bytes,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    # Compute hash
    sbom_hash = hashlib.sha256(sbom_bytes).hexdigest()
    
    # Load certificate
    with open(cert_file, "r") as cert_f:
        cert_pem = cert_f.read()
    
    return {
        "sbom": sbom_dict,  # Original SBOM without metadata
        "signature": base64.b64encode(signature).decode('ascii'),
        "cert": cert_pem,
        "ts": meta["issued_at"],
        "nonce": meta["nonce"],
        "sbom_sha256": sbom_hash
    }

def publisher_worker(device_id, cert_parent_dir, mqtt_host, mqtt_port, rate_s, rounds, 
                    results_q, watch_q, payload_size_kb=10):
    """MQTT publisher worker that creates properly signed SBOM payloads."""
    client = mqtt.Client(client_id=device_id, clean_session=True)
    
    # Setup TLS with client certificates
    cert_info = find_client_cert_for_device(cert_parent_dir, device_id)
    if cert_info:
        certfile, keyfile, ca = cert_info
        try:
            client.tls_set(ca_certs=ca, certfile=certfile, keyfile=keyfile)
            client.tls_insecure_set(False)  # Verify server cert
        except Exception as e:
            print(f"[{device_id}] TLS setup failed: {e}")
            return
    else:
        print(f"[{device_id}] No certificates found")
        return
    
    publish_times = {}
    lock = threading.Lock()
    
    def on_connect(cli, userdata, flags, rc):
        if rc != 0:
            print(f"[{device_id}] Connect failed with rc={rc}")
    
    def on_publish(cli, userdata, mid):
        t_ack = time.time()
        with lock:
            if mid in publish_times:
                rec = publish_times.pop(mid)
                results_q.put({
                    "device": device_id,
                    "sbom_id": rec["sbom_id"],
                    "mid": mid,
                    "t_sent": rec["t_sent"],
                    "t_ack": t_ack,
                    "success": True
                })
    
    client.on_connect = on_connect
    client.on_publish = on_publish
    
    try:
        client.connect(mqtt_host, mqtt_port)
        client.loop_start()
    except Exception as e:
        print(f"[{device_id}] Connect error: {e}")
        return
    
    for r in range(rounds):
        sbom_id = str(uuid.uuid4())
        
        # Load and sign SBOM
        try:
            sbom = load_sample_sbom()
            signed_payload = sign_sbom(sbom, certfile, keyfile)
            signed_payload["sbom_id"] = sbom_id  # Add for tracking
            
            # Adjust payload size if needed
            payload_json = json.dumps(signed_payload)
            current_size = len(payload_json.encode('utf-8'))
            target_size = payload_size_kb * 1024
            
            if current_size < target_size:
                # Add padding
                padding_size = target_size - current_size
                padding = "X" * padding_size
                signed_payload["padding"] = padding
                payload_json = json.dumps(signed_payload)
            
            topic = f"{MQTT_TOPIC_BASE}{device_id}"
            
            info = client.publish(topic, payload_json, qos=1)
            mid = getattr(info, "mid", None)
            t_sent = time.time()
            
            with lock:
                publish_times[mid] = {"sbom_id": sbom_id, "t_sent": t_sent}
            
            watch_q.put(sbom_id)
            
        except Exception as e:
            results_q.put({
                "device": device_id,
                "sbom_id": sbom_id,
                "mid": None,
                "t_sent": time.time(),
                "t_ack": None,
                "success": False,
                "err": str(e)
            })
        
        time.sleep(rate_s)
    
    client.loop_stop()
    client.disconnect()

def poll_mongo_for_sboms(mongo_uri, db_name, watch_q, out_q, poll_interval=0.5, timeout=60):
    """Poll MongoDB for SBOM persistence."""
    client = MongoClient(mongo_uri, tls=True, tlsAllowInvalidCertificates=True)
    db = client[db_name]
    
    while not stop_event.is_set():
        try:
            sbom_id = watch_q.get(timeout=1.0)
        except Empty:
            continue
        
        found = False
        t0 = time.time()
        
        while time.time() - t0 < timeout and not found:
            for coll_name in db.list_collection_names():
                coll = db[coll_name]
                doc = coll.find_one({"sbom_id": sbom_id})
                if doc:
                    oid = doc.get("_id")
                    if oid and hasattr(oid, "generation_time"):
                        ts_written = int(oid.generation_time.timestamp() * 1000)
                    else:
                        ts_written = int(time.time() * 1000)
                    
                    out_q.put({
                        "sbom_id": sbom_id, 
                        "ts_written": ts_written, 
                        "coll": coll_name
                    })
                    found = True
                    break
            if not found:
                time.sleep(poll_interval)
        
        if not found:
            out_q.put({"sbom_id": sbom_id, "ts_written": None, "coll": None})

def writer_thread(pub_q, mongo_q, docker_stats_q, out_prefix):
    """Write results to CSV files."""
    ts = int(time.time())
    pub_file = f"{out_prefix}_publish_results_{ts}.csv"
    mongo_file = f"{out_prefix}_mongo_results_{ts}.csv"
    stats_file = f"{out_prefix}_docker_stats_{ts}.csv"
    
    pub_f = open(pub_file, "w", newline="")
    pub_writer = csv.DictWriter(pub_f, fieldnames=[
        "device", "sbom_id", "mid", "t_sent", "t_ack", "success", "err"
    ])
    pub_writer.writeheader()
    
    mongo_f = open(mongo_file, "w", newline="")
    mongo_writer = csv.DictWriter(mongo_f, fieldnames=["sbom_id", "ts_written", "coll"])
    mongo_writer.writeheader()
    
    stats_f = open(stats_file, "w", newline="")
    stats_writer = csv.DictWriter(stats_f, fieldnames=["ts", "service", "cpu", "mem", "err"])
    stats_writer.writeheader()
    
    try:
        while not stop_event.is_set() or not pub_q.empty() or not mongo_q.empty() or not docker_stats_q.empty():
            try:
                r = pub_q.get(timeout=0.5)
                pub_writer.writerow(r)
                pub_f.flush()
            except Empty:
                pass
            try:
                m = mongo_q.get(timeout=0.5)
                mongo_writer.writerow(m)
                mongo_f.flush()
            except Empty:
                pass
            try:
                s = docker_stats_q.get(timeout=0.5)
                stats_writer.writerow(s)
                stats_f.flush()
            except Empty:
                pass
            time.sleep(0.05)
    finally:
        pub_f.close()
        mongo_f.close()
        stats_f.close()
    print(f"[writer] CSVs written: {pub_file}, {mongo_file}, {stats_file}")

def run_baseline_test(args):
    """Run baseline functional test: N=10 devices, small payload, 1 publish per 60s."""
    print("=== Running Baseline Functional Test ===")
    print("N=10 devices, ~10KB payload, 1 publish per 60s")
    
    # Setup
    publish_q = Queue()
    mongo_q = Queue()
    docker_stats_q = Queue()
    
    # Start monitoring threads
    stats_thread = threading.Thread(
        target=sample_docker_stats, 
        args=(DOCKER_SERVICES_TO_SAMPLE, docker_stats_q, 2), 
        daemon=True
    )
    stats_thread.start()
    
    mongo_thread = threading.Thread(
        target=poll_mongo_for_sboms,
        args=(f"mongodb://user:{args.mongo_pass}@localhost:27017/?tls=true", 
              MONGO_DB, Queue(), mongo_q, 0.5, 120),
        daemon=True
    )
    mongo_thread.start()
    
    writer_thread_handle = threading.Thread(
        target=writer_thread,
        args=(publish_q, mongo_q, docker_stats_q, "baseline"),
        daemon=True
    )
    writer_thread_handle.start()
    
    # Start publishers
    publisher_threads = []
    watch_q = Queue()
    
    for i in range(10):
        dev = f"sbom-tracelet-{i+1}"
        t = threading.Thread(
            target=publisher_worker,
            args=(dev, args.cert_parent, MQTT_BROKER_HOST, MQTT_BROKER_PORT, 
                  60.0, 1, publish_q, watch_q, 10)
        )
        t.start()
        publisher_threads.append(t)
        time.sleep(0.1)  # Stagger starts
    
    # Wait for completion
    for t in publisher_threads:
        t.join()
    
    time.sleep(10)  # Wait for final processing
    stop_event.set()
    writer_thread_handle.join(timeout=5)
    
    print("Baseline test completed")

def run_connection_ramp_test(args):
    """Run connection ramp test: gradually increase connections to find limits."""
    print("=== Running Connection Ramp Test ===")

    # Determine max devices based on available certificates
    if os.path.exists(args.cert_parent):
        max_available = len([d for d in os.listdir(args.cert_parent) if d.startswith('sbom-tracelet-')])
    else:
        max_available = 0
    ramp_stages = [100, 200, 300, 400, 500, 750, min(1000, max_available)]
    ramp_stages = [s for s in ramp_stages if s <= max_available]  # Filter out stages beyond available certs
    results = []
    
    for n_devices in ramp_stages:
        print(f"Testing with {n_devices} devices...")
        
        publish_q = Queue()
        watch_q = Queue()
        
        # Start publishers
        publisher_threads = []
        start_time = time.time()
        
        connected_count = 0
        failed_count = 0
        
        for i in range(n_devices):
            dev = f"sbom-tracelet-{i+1}"
            t = threading.Thread(
                target=publisher_worker,
                args=(dev, args.cert_parent, MQTT_BROKER_HOST, MQTT_BROKER_PORT,
                      300.0, 1, publish_q, watch_q, 1)  # 1KB, 1 publish every 5 min
            )
            t.start()
            publisher_threads.append(t)
            
            # Small stagger to avoid thundering herd
            time.sleep(0.01)
        
        # Wait a bit for connections to establish
        time.sleep(10)
        
        # Check connection success (simplified - in real implementation would need more sophisticated tracking)
        successful_publishes = 0
        while not publish_q.empty():
            try:
                result = publish_q.get_nowait()
                if result.get("success"):
                    successful_publishes += 1
            except Empty:
                break
        
        results.append({
            "n_devices": n_devices,
            "successful_publishes": successful_publishes,
            "duration": time.time() - start_time
        })
        
        print(f"  {n_devices} devices: {successful_publishes} successful publishes")
        
        # Cleanup
        for t in publisher_threads:
            t.join(timeout=1)
        
        # Check if we're hitting limits
        if successful_publishes < n_devices * 0.8:  # Less than 80% success rate
            print(f"Detected failure threshold at {n_devices} devices")
            break
        
        time.sleep(5)  # Cool down between stages
    
    # Save ramp results
    with open(f"ramp_results_{int(time.time())}.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["n_devices", "successful_publishes", "duration"])
        writer.writeheader()
        writer.writerows(results)
    
    print("Connection ramp test completed")

def run_sustained_burst_test(args):
    """Run sustained ingestion + burst test."""
    print("=== Running Sustained + Burst Test ===")

    # Check available certificates
    if os.path.exists(args.cert_parent):
        max_available = len([d for d in os.listdir(args.cert_parent) if d.startswith('sbom-tracelet-')])
    else:
        max_available = 0
    sustained_devices = min(200, max_available)
    burst_devices = min(500, max_available)

    print(f"Phase 1: Sustained load ({sustained_devices} devices, 1/60s for 10 min)")
    
    publish_q = Queue()
    mongo_q = Queue()
    docker_stats_q = Queue()
    watch_q = Queue()
    
    # Start monitoring
    stats_thread = threading.Thread(
        target=sample_docker_stats, 
        args=(DOCKER_SERVICES_TO_SAMPLE, docker_stats_q, 5), 
        daemon=True
    )
    stats_thread.start()
    
    mongo_thread = threading.Thread(
        target=poll_mongo_for_sboms,
        args=(f"mongodb://user:{args.mongo_pass}@localhost:27017/?tls=true", 
              MONGO_DB, watch_q, mongo_q, 0.5, 120),
        daemon=True
    )
    mongo_thread.start()
    
    writer_thread_handle = threading.Thread(
        target=writer_thread,
        args=(publish_q, mongo_q, docker_stats_q, "sustained"),
        daemon=True
    )
    writer_thread_handle.start()
    
    # Start sustained publishers
    publisher_threads = []
    for i in range(sustained_devices):
        dev = f"sbom-tracelet-{i+1}"
        t = threading.Thread(
            target=publisher_worker,
            args=(dev, args.cert_parent, MQTT_BROKER_HOST, MQTT_BROKER_PORT,
                  60.0, 10, publish_q, watch_q, 10)  # 10 rounds = 10 minutes
        )
        t.start()
        publisher_threads.append(t)
        time.sleep(0.05)

    # Wait for sustained phase
    time.sleep(600)  # 10 minutes

    print(f"Phase 2: Burst load ({burst_devices} devices publish simultaneously)")

    burst_publish_q = Queue()
    burst_watch_q = Queue()

    burst_threads = []
    burst_start = time.time()

    for i in range(burst_devices):
        dev = f"sbom-tracelet-{i+1}"
        t = threading.Thread(
            target=publisher_worker,
            args=(dev, args.cert_parent, MQTT_BROKER_HOST, MQTT_BROKER_PORT,
                  0.1, 1, burst_publish_q, burst_watch_q, 10)  # Quick burst
        )
        t.start()
        burst_threads.append(t)
    
    # Wait for burst completion
    for t in burst_threads:
        t.join()
    
    burst_duration = time.time() - burst_start
    print(".2f")
    
    # Cleanup
    for t in publisher_threads:
        t.join(timeout=1)
    
    time.sleep(10)
    stop_event.set()
    writer_thread_handle.join(timeout=5)
    
    print("Sustained + burst test completed")

def generate_charts(csv_prefix):
    """Generate charts from test results."""
    try:
        # Load publish results
        pub_file = None
        for f in os.listdir("."):
            if f.startswith(f"{csv_prefix}_publish_results_") and f.endswith(".csv"):
                pub_file = f
                break
        
        if not pub_file:
            print("No publish results CSV found for charting")
            return
        
        # Load data
        publish_data = []
        with open(pub_file, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                publish_data.append(row)
        
        if not publish_data:
            print("No data in publish results CSV")
            return
        
        # Convert to DataFrame-like structure
        devices = [d["device"] for d in publish_data]
        latencies = []
        for d in publish_data:
            if d.get("t_ack") and d.get("t_sent"):
                lat = float(d["t_ack"]) - float(d["t_sent"])
                latencies.append(lat)
        
        if latencies:
            # Create latency distribution plot
            plt.figure(figsize=(12, 8))
            
            plt.subplot(2, 2, 1)
            plt.hist(latencies, bins=50, alpha=0.7, edgecolor='black')
            plt.xlabel('Publish Latency (seconds)')
            plt.ylabel('Frequency')
            plt.title('Publish Latency Distribution')
            
            plt.subplot(2, 2, 2)
            plt.boxplot(latencies)
            plt.ylabel('Latency (seconds)')
            plt.title('Latency Box Plot')
            
            plt.subplot(2, 2, 3)
            success_rate = sum(1 for d in publish_data if d.get("success") == "True") / len(publish_data)
            plt.bar(['Success', 'Failure'], [success_rate, 1-success_rate])
            plt.ylabel('Rate')
            plt.title(f'Publish Success Rate: {success_rate:.2%}')
            
            plt.subplot(2, 2, 4)
            plt.scatter(range(len(latencies)), sorted(latencies))
            plt.xlabel('Sample')
            plt.ylabel('Latency (seconds)')
            plt.title('Latency CDF')
            
            plt.tight_layout()
            chart_file = f"{csv_prefix}_charts_{int(time.time())}.png"
            plt.savefig(chart_file, dpi=150, bbox_inches='tight')
            print(f"Charts saved to {chart_file}")
            
            # Print summary statistics
            print("\n=== Test Summary ===")
            print(f"Total publishes: {len(publish_data)}")
            print(f"Success rate: {success_rate:.2%}")
            if latencies:
                print(f"Mean latency: {mean(latencies):.3f}s")
                print(f"Median latency: {median(latencies):.3f}s")
                print(f"95th percentile: {quantiles(latencies, n=20)[18]:.3f}s")
                print(f"99th percentile: {quantiles(latencies, n=100)[98]:.3f}s")
    
    except Exception as e:
        print(f"Error generating charts: {e}")

def update_acl_file(max_devices):
    """Update the ACL file to allow all test devices."""
    acl_lines = [
        "%% allow test devices to publish to their own topics",
    ]

    for i in range(1, max_devices + 1):
        device_id = f"sbom-tracelet-{i}"
        acl_lines.append(f'{{allow, {{client, "{device_id}"}}, publish, ["/device/sbom/{device_id}"]}}.')

    # Add the existing rules
    acl_lines.extend([
        '',
        '{allow, {user, "debug-device"}, publish, ["/device/sbom/debug-device"]}.',
        '',
        '%% allow backend user `mqttUser` to subscribe to all device sbom topics',
        '{allow, {user, "mqttUser"}, subscribe, ["/device/sbom/#"]}.',
        '',
        '%% deny everyone else publish or subscribe on device/sbom/...',
        '{deny, all, all, ["/device/sbom/#"]}.',
        '',
        '%% for convenience during testing, allow everything else (optional)',
        '{allow, all}.',
        ''
    ])

    with open('acl.conf', 'w') as f:
        f.write('\n'.join(acl_lines))

    print(f"Updated ACL file to allow {max_devices} devices")

def stop_tracelet_containers():
    """Stop any running tracelet containers to prevent interference."""
    try:
        # Stop containers with names starting with tracelet
        run_cmd("docker stop $(docker ps -q --filter name=tracelet) 2>/dev/null || true", check=False)
        print("[setup] Stopped existing tracelet containers")
    except Exception as e:
        print(f"[warn] Could not stop tracelet containers: {e}")

def create_docker_compose_without_tracelets():
    """Create a temporary docker-compose file without tracelet services."""
    import yaml

    with open('docker-compose.yaml', 'r') as f:
        compose_data = yaml.safe_load(f)

    # Remove all tracelet services
    services_to_remove = [s for s in compose_data['services'].keys() if s.startswith('tracelet')]
    for service in services_to_remove:
        del compose_data['services'][service]

    # Write temporary compose file
    with open('docker-compose.test.yaml', 'w') as f:
        yaml.dump(compose_data, f, default_flow_style=False)

    return 'docker-compose.test.yaml'

def main():
    parser = argparse.ArgumentParser(description="IoTrace Scalability Test Runner")
    parser.add_argument("--test", choices=["baseline", "ramp", "sustained_burst", "all"], 
                       default="baseline", help="Test type to run")
    parser.add_argument("--cert-parent", default=DEFAULT_CERT_PARENT)
    parser.add_argument("--runsh", default=DEFAULT_RUN_SH)
    parser.add_argument("--mongo-pass", default=os.environ.get("MONGO_PASSWORD", "password"))
    parser.add_argument("--out-prefix", default="iot_test")
    parser.add_argument("--no-charts", action="store_true", help="Skip chart generation")
    parser.add_argument("--no-tracelets", action="store_true", help="Run system without tracelet containers")
    
    args = parser.parse_args()
    
    # Determine max devices needed based on test type
    max_devices = 15  # default
    if args.test in ["ramp", "all"]:
        max_devices = 1000  # for ramp test
    elif args.test == "sustained_burst":
        max_devices = 500  # for burst test

    # Setup system
    if os.path.exists(args.runsh):
        if args.no_tracelets:
            print(f"[setup] Generating certificates for {max_devices} devices...")
            update_acl_file(max_devices)
            run_cmd(f"bash {args.runsh} {max_devices}")  # Generate certs for max devices

            print("[setup] Stopping existing tracelet containers...")
            stop_tracelet_containers()

            print("[setup] Creating test compose file without tracelets...")
            test_compose = create_docker_compose_without_tracelets()

            print("[setup] Starting docker-compose without tracelets...")
            # Use the test compose file instead of the original
            run_cmd(f"docker compose -f {test_compose} up -d --force-recreate --build")
        else:
            print(f"[setup] Generating certificates for {max_devices} devices...")
            update_acl_file(max_devices)
            run_cmd(f"bash {args.runsh} {max_devices}")  # Generate certs for max devices
    else:
        print("[setup] run.sh not found, assuming system is already running")
    
    # Wait for system to be ready
    ok = wait_for_aggregator_health(timeout=120)
    if not ok:
        print("[warn] Aggregator not healthy, continuing anyway")
    
    # Run tests
    if args.test in ["baseline", "all"]:
        run_baseline_test(args)
        if not args.no_charts:
            generate_charts("baseline")
    
    if args.test in ["ramp", "all"]:
        run_connection_ramp_test(args)
    
    if args.test in ["sustained_burst", "all"]:
        run_sustained_burst_test(args)
        if not args.no_charts:
            generate_charts("sustained")
    
    print("All tests completed!")

if __name__ == "__main__":
    main()

def run_cmd_with_test_compose(cmd, test_compose_file):
    """Run docker compose command with test compose file."""
    return run_cmd(cmd.replace('docker compose', f'docker compose -f {test_compose_file}'))

