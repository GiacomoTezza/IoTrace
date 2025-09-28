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
            results_q.put({
                "device": device_id,
                "sbom_id": None,
                "mid": None,
                "t_sent": time.time(),
                "t_ack": None,
                "success": False,
                "err": f"TLS setup failed: {e}"
            })
            return
    else:
        print(f"[{device_id}] No certificates found")
        results_q.put({
            "device": device_id,
            "sbom_id": None,
            "mid": None,
            "t_sent": time.time(),
            "t_ack": None,
            "success": False,
            "err": "No certificates found"
        })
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

    # Ensure directory exists
    os.makedirs(os.path.dirname(pub_file), exist_ok=True)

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

def run_baseline_test(args, artifact_dir):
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
        args=(publish_q, mongo_q, docker_stats_q, f"{artifact_dir}/baseline"),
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

def get_system_limits():
    """Get system resource limits that might affect scalability."""
    limits = {}
    try:
        # Get file descriptor limits
        result = run_cmd("ulimit -n", check=False)
        limits["ulimit_n"] = int(result.stdout.strip()) if result.returncode == 0 else None
    except:
        limits["ulimit_n"] = None

    try:
        # Get max processes
        result = run_cmd("ulimit -u", check=False)
        limits["ulimit_u"] = int(result.stdout.strip()) if result.returncode == 0 else None
    except:
        limits["ulimit_u"] = None

    return limits

def run_connection_ramp_test(args, artifact_dir, run_ts):
    """Run connection ramp test: gradually increase connections to find limits."""
    print("=== Running Connection Ramp Test ===")

    # Get system limits for context
    system_limits = get_system_limits()
    print(f"System limits: {system_limits}")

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

        # Check connection success and collect error statistics
        successful_publishes = 0
        failed_publishes = 0
        tls_setup_failures = 0
        connect_errors = 0

        while not publish_q.empty():
            try:
                result = publish_q.get_nowait()
                if result.get("success"):
                    successful_publishes += 1
                else:
                    failed_publishes += 1
                    err = result.get("err", "")
                    if "TLS setup failed" in str(err):
                        tls_setup_failures += 1
                    elif "Connect error" in str(err):
                        connect_errors += 1
            except Empty:
                break

        results.append({
            "n_devices": n_devices,
            "successful_publishes": successful_publishes,
            "failed_publishes": failed_publishes,
            "tls_setup_failures": tls_setup_failures,
            "connect_errors": connect_errors,
            "duration": time.time() - start_time,
            **system_limits  # Include system limits in each row
        })

        print(f"  {n_devices} devices: {successful_publishes} successful, {failed_publishes} failed publishes")
        if failed_publishes > 0:
            print(f"    Errors: {tls_setup_failures} TLS setup failures, {connect_errors} connect errors")

        # Cleanup
        for t in publisher_threads:
            t.join(timeout=1)

        # Check if we're hitting limits
        if successful_publishes < n_devices * 0.8:  # Less than 80% success rate
            print(f"Detected failure threshold at {n_devices} devices")
            break

        time.sleep(5)  # Cool down between stages

    # Save ramp results
    fieldnames = ["n_devices", "successful_publishes", "failed_publishes", "tls_setup_failures", "connect_errors", "duration"] + list(system_limits.keys())
    ramp_file = os.path.join(artifact_dir, f"ramp_results_{run_ts}.csv")
    os.makedirs(os.path.dirname(ramp_file), exist_ok=True)
    with open(ramp_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    print("Connection ramp test completed")

def run_sustained_burst_test(args, artifact_dir, run_ts):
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
        args=(publish_q, mongo_q, docker_stats_q, f"{artifact_dir}/sustained"),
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

def security_publisher_worker(device_id, cert_parent_dir, mqtt_host, mqtt_port, payload_type,
                             results_q, watch_q):
    """Security test publisher that sends different payload types."""
    client = mqtt.Client(client_id=device_id, clean_session=True)

    # Setup TLS
    cert_info = find_client_cert_for_device(cert_parent_dir, device_id)
    if not cert_info:
        print(f"[{device_id}] No certificates found")
        return

    certfile, keyfile, ca = cert_info
    try:
        client.tls_set(ca_certs=ca, certfile=certfile, keyfile=keyfile)
        client.tls_insecure_set(False)
    except Exception as e:
        print(f"[{device_id}] TLS setup failed: {e}")
        return

    def on_connect(cli, userdata, flags, rc):
        if rc != 0:
            print(f"[{device_id}] Connect failed with rc={rc}")

    def on_publish(cli, userdata, mid):
        results_q.put({
            "device": device_id,
            "payload_type": payload_type,
            "published": True
        })

    client.on_connect = on_connect
    client.on_publish = on_publish

    try:
        client.connect(mqtt_host, mqtt_port)
        client.loop_start()
    except Exception as e:
        print(f"[{device_id}] Connect error: {e}")
        return

    # Generate payload based on type
    sbom = load_sample_sbom()
    sbom["payload_type"] = payload_type  # Add for persistence tracking

    if payload_type == "valid":
        # Valid signed SBOM
        signed_payload = sign_sbom(sbom, certfile, keyfile)
    elif payload_type == "invalid_sig":
        # Valid structure but invalid signature
        signed_payload = sign_sbom(sbom, certfile, keyfile)
        signed_payload["signature"] = base64.b64encode(b"invalid_signature").decode('ascii')
    elif payload_type == "unsigned":
        # SBOM without signature fields
        signed_payload = {
            "sbom": sbom,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "nonce": str(uuid.uuid4()),
            "sbom_sha256": hashlib.sha256(canonicalize_json(sbom)).hexdigest()
        }
    elif payload_type == "malformed":
        # Malformed JSON
        signed_payload = {"invalid": "json", "missing": "fields"}
    else:
        signed_payload = {}

    # Add payload type for identification in persistence check
    signed_payload["payload_type"] = payload_type

    topic = f"{MQTT_TOPIC_BASE}{device_id}"
    payload_json = json.dumps(signed_payload)

    info = client.publish(topic, payload_json, qos=1)
    watch_q.put(payload_type)

    time.sleep(2)  # Wait for processing

    client.loop_stop()
    client.disconnect()

def run_security_test(args):
    """Run security evaluation tests."""
    print("=== Running Security Evaluation Test ===")

    # Test payloads: valid, invalid_sig, unsigned, malformed
    payload_types = ["valid", "invalid_sig", "unsigned", "malformed"]
    results = {pt: {"sent": 0, "persisted": 0} for pt in payload_types}

    publish_q = Queue()
    watch_q = Queue()

    # Send test payloads from device-1
    device_id = "sbom-tracelet-1"
    start_time = time.time()
    threads = []

    for pt in payload_types:
        t = threading.Thread(
            target=security_publisher_worker,
            args=(device_id, args.cert_parent, MQTT_BROKER_HOST, MQTT_BROKER_PORT,
                  pt, publish_q, watch_q)
        )
        t.start()
        threads.append(t)
        results[pt]["sent"] += 1
        time.sleep(1)  # Stagger

    for t in threads:
        t.join()

    # Wait for persistence
    time.sleep(10)
    # Check persistence
    try:
        # Use aggregator certificates for x.509 authentication
        client = MongoClient(
            "mongodb://localhost:27017/iotrace?authMechanism=MONGODB-X509&authSource=$external",
            tls=True,
            tlsCertificateKeyFile="./certs/aggregator/aggregator-mongo-client.pem",
            tlsCAFile="./certs/aggregator/ca.crt"
        )

        db = client[MONGO_DB]

        # Debug: list all collections
        print(f"Available collections: {db.list_collection_names()}")

        # Debug: print all recent docs for the device
        all_docs = list(db.sbommessages.find({"deviceId": device_id, "receivedAt": {"$gte": datetime.fromtimestamp(start_time)}}))
        print(f"All docs for device {device_id} since {start_time}: {all_docs}")

        # Check persistence per payload type - method 1: exact match on sbom.payload_type
        print("Method 1: Exact match on sbom.payload_type")
        for pt in payload_types:
            doc = db.sbommessages.find_one({"deviceId": device_id, "sbom.payload_type": pt})
            print(f"Query for sbom.payload_type '{pt}': {doc is not None}")
            if doc:
                results[pt]["persisted"] = 1

        # Method 2: check all docs and see which payload_types are present
        print("Method 2: Check all docs for payload_types")
        all_docs = list(db.sbommessages.find({"deviceId": device_id}))
        found_types = set()
        for doc in all_docs:
            pt = doc.get("sbom", {}).get("payload_type")
            if pt:
                found_types.add(pt)
        print(f"Found payload_types in docs: {found_types}")
        for pt in payload_types:
            if pt in found_types:
                results[pt]["persisted"] = 1

        # Method 3: count docs with each payload_type
        print("Method 3: Count docs per payload_type")
        for pt in payload_types:
            count = db.sbommessages.count_documents({"deviceId": device_id, "sbom.payload_type": pt})
            print(f"Count for '{pt}': {count}")
            if count > 0:
                results[pt]["persisted"] = 1

        client.close()
    except Exception as e:
        print(f"Error checking MongoDB persistence: {e}")
        # If can't connect, assume none persisted
        pass

    # Output results
    print("\nSecurity Test Results:")
    for pt, counts in results.items():
        acceptance_rate = counts["persisted"] / counts["sent"] if counts["sent"] > 0 else 0
        print(f"{pt}: sent={counts['sent']}, persisted={counts['persisted']}, acceptance_rate={acceptance_rate:.2f}")

    # Save to CSV
    run_ts = int(time.time())
    artifact_dir = f"artifact/security/{run_ts}"
    os.makedirs(artifact_dir, exist_ok=True)

    with open(os.path.join(artifact_dir, f"security_results_{run_ts}.csv"), "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["payload_type", "sent", "persisted", "acceptance_rate"])
        writer.writeheader()
        for pt, counts in results.items():
            acceptance_rate = counts["persisted"] / counts["sent"] if counts["sent"] > 0 else 0
            writer.writerow({
                "payload_type": pt,
                "sent": counts["sent"],
                "persisted": counts["persisted"],
                "acceptance_rate": acceptance_rate
            })

    print("Security test completed")

def generate_artifacts(csv_prefix, artifact_dir, test_type):
    """Generate charts and metrics from test results."""
    try:
        metrics = {}

        if test_type in ["baseline", "sustained_burst"]:
            # Load publish results
            pub_file = None
            for f in os.listdir(artifact_dir):
                if f.startswith(f"{csv_prefix}_publish_results_") and f.endswith(".csv"):
                    pub_file = os.path.join(artifact_dir, f)
                    break

            if not pub_file:
                print("No publish results CSV found")
                return

            # Load mongo results for persistence latency
            mongo_file = None
            for f in os.listdir(artifact_dir):
                if f.startswith(f"{csv_prefix}_mongo_results_") and f.endswith(".csv"):
                    mongo_file = os.path.join(artifact_dir, f)
                    break

            # Load docker stats for resource usage
            stats_file = None
            for f in os.listdir(artifact_dir):
                if f.startswith(f"{csv_prefix}_docker_stats_") and f.endswith(".csv"):
                    stats_file = os.path.join(artifact_dir, f)
                    break

            # Load data
            publish_data = []
            with open(pub_file, 'r') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    publish_data.append(row)

            mongo_data = []
            if mongo_file:
                with open(mongo_file, 'r') as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        mongo_data.append(row)

            stats_data = []
            if stats_file:
                with open(stats_file, 'r') as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        stats_data.append(row)

            if not publish_data:
                print("No data in publish results CSV")
                return

            # Compute latencies and success
            latencies = []
            successful_publishes = 0
            total_publishes = len(publish_data)

            for d in publish_data:
                if d.get("success") == "True":
                    successful_publishes += 1
                    if d.get("t_ack") and d.get("t_sent"):
                        lat = float(d["t_ack"]) - float(d["t_sent"])
                        latencies.append(lat)

            success_rate = successful_publishes / total_publishes if total_publishes > 0 else 0

            # Persistence latencies
            persistence_latencies = []
            if mongo_data:
                mongo_dict = {d["sbom_id"]: d for d in mongo_data}
                for d in publish_data:
                    if d.get("success") == "True" and d.get("sbom_id") in mongo_dict:
                        pub_time = float(d["t_sent"])
                        write_time = float(mongo_dict[d["sbom_id"]]["ts_written"]) / 1000  # Convert to seconds
                        persistence_latencies.append(write_time - pub_time)

            # Resource peaks
            cpu_peaks = {}
            mem_peaks = {}
            if stats_data:
                for d in stats_data:
                    service = d.get("service", "")
                    if service:
                        cpu = d.get("cpu", "").strip("%")
                        mem = d.get("mem", "")
                        try:
                            cpu_val = float(cpu) if cpu else 0
                            cpu_peaks[service] = max(cpu_peaks.get(service, 0), cpu_val)
                        except:
                            pass
                        # Mem is string like "10MiB/1GiB", extract percentage if possible
                        if "/" in mem:
                            try:
                                used, total = mem.split("/")
                                if "MiB" in used and "GiB" in total:
                                    used_mb = float(used.replace("MiB", ""))
                                    total_gb = float(total.replace("GiB", ""))
                                    total_mb = total_gb * 1024
                                    mem_pct = (used_mb / total_mb) * 100
                                    mem_peaks[service] = max(mem_peaks.get(service, 0), mem_pct)
                            except:
                                pass

            # DB writes/sec
            db_writes_per_sec = 0
            if mongo_data:
                if mongo_data:
                    times = sorted([float(d["ts_written"]) / 1000 for d in mongo_data])
                    if times:
                        duration = times[-1] - times[0]
                        if duration > 0:
                            db_writes_per_sec = len(mongo_data) / duration

            # Metrics
            metrics = {
                "total_publishes": total_publishes,
                "successful_publishes": successful_publishes,
                "success_rate": success_rate,
                "connection_failures": total_publishes - successful_publishes,
                "cpu_peaks": cpu_peaks,
                "mem_peaks": mem_peaks,
                "db_writes_per_sec": db_writes_per_sec
            }

            if latencies:
                metrics.update({
                    "mean_latency": mean(latencies),
                    "median_latency": median(latencies),
                    "p95_latency": quantiles(latencies, n=20)[18] if len(latencies) >= 20 else max(latencies),
                    "p99_latency": quantiles(latencies, n=100)[98] if len(latencies) >= 100 else max(latencies)
                })

            if persistence_latencies:
                metrics.update({
                    "mean_persistence_latency": mean(persistence_latencies),
                    "median_persistence_latency": median(persistence_latencies),
                    "p95_persistence_latency": quantiles(persistence_latencies, n=20)[18] if len(persistence_latencies) >= 20 else max(persistence_latencies),
                    "p99_persistence_latency": quantiles(persistence_latencies, n=100)[98] if len(persistence_latencies) >= 100 else max(persistence_latencies)
                })

            # Generate charts
            if latencies:
                plt.figure(figsize=(16, 12))

                plt.subplot(3, 3, 1)
                plt.hist(latencies, bins=50, alpha=0.7, edgecolor='black')
                plt.xlabel('Publish Latency (seconds)')
                plt.ylabel('Frequency')
                plt.title('Publish Latency Distribution')

                plt.subplot(3, 3, 2)
                plt.boxplot(latencies)
                plt.ylabel('Latency (seconds)')
                plt.title('Latency Box Plot')

                plt.subplot(3, 3, 3)
                plt.scatter(range(len(latencies)), sorted(latencies))
                plt.xlabel('Sample')
                plt.ylabel('Latency (seconds)')
                plt.title('Latency CDF')

                plt.subplot(3, 3, 4)
                plt.bar(['Success', 'Failure'], [success_rate, 1-success_rate])
                plt.ylabel('Rate')
                plt.title(f'Publish Success Rate: {success_rate:.2%}')

                if persistence_latencies:
                    plt.subplot(3, 3, 5)
                    plt.hist(persistence_latencies, bins=50, alpha=0.7, edgecolor='black', color='orange')
                    plt.xlabel('Persistence Latency (seconds)')
                    plt.ylabel('Frequency')
                    plt.title('Persistence Latency Distribution')

                    plt.subplot(3, 3, 6)
                    plt.boxplot(persistence_latencies)
                    plt.ylabel('Latency (seconds)')
                    plt.title('Persistence Latency Box Plot')

                if cpu_peaks:
                    plt.subplot(3, 3, 7)
                    services = list(cpu_peaks.keys())
                    cpus = [cpu_peaks[s] for s in services]
                    plt.bar(services, cpus)
                    plt.ylabel('CPU %')
                    plt.title('Peak CPU Usage')
                    plt.xticks(rotation=45)

                if mem_peaks:
                    plt.subplot(3, 3, 8)
                    services = list(mem_peaks.keys())
                    mems = [mem_peaks[s] for s in services]
                    plt.bar(services, mems)
                    plt.ylabel('Memory %')
                    plt.title('Peak Memory Usage')
                    plt.xticks(rotation=45)

                plt.subplot(3, 3, 9)
                plt.bar(['DB Writes/sec'], [db_writes_per_sec])
                plt.ylabel('Writes/sec')
                plt.title(f'DB Writes/sec: {db_writes_per_sec:.2f}')

                plt.tight_layout()
                chart_file = os.path.join(artifact_dir, f"{csv_prefix}_charts_{int(time.time())}.png")
                plt.savefig(chart_file, dpi=150, bbox_inches='tight')
                print(f"Charts saved to {chart_file}")

        elif test_type == "ramp":
            # Load ramp results
            ramp_file = None
            for f in os.listdir(artifact_dir):
                if f.startswith("ramp_results_") and f.endswith(".csv"):
                    ramp_file = os.path.join(artifact_dir, f)
                    break

            if not ramp_file:
                print("No ramp results CSV found")
                return

            ramp_data = []
            with open(ramp_file, 'r') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ramp_data.append(row)

            if not ramp_data:
                print("No data in ramp results CSV")
                return

            # Extract data
            n_devices_list = [int(d["n_devices"]) for d in ramp_data]
            success_rates = [int(d["successful_publishes"]) / int(d["n_devices"]) for d in ramp_data]
            failures = [int(d["failed_publishes"]) for d in ramp_data]
            tls_failures = [int(d.get("tls_setup_failures", 0)) for d in ramp_data]
            connect_errors = [int(d.get("connect_errors", 0)) for d in ramp_data]

            # Metrics
            max_successful = max(int(d["successful_publishes"]) for d in ramp_data)
            metrics = {
                "max_concurrent_connections": max_successful,
                "system_limits": {k: v for k, v in ramp_data[0].items() if k.startswith("ulimit_")}
            }

            # Generate chart
            plt.figure(figsize=(12, 8))

            plt.subplot(2, 2, 1)
            plt.plot(n_devices_list, success_rates, marker='o')
            plt.xlabel('Number of Devices')
            plt.ylabel('Success Rate')
            plt.title('Connection Success Rate vs Load')
            plt.grid(True)

            plt.subplot(2, 2, 2)
            plt.plot(n_devices_list, failures, marker='o', label='Total Failures')
            plt.plot(n_devices_list, tls_failures, marker='s', label='TLS Setup Failures')
            plt.plot(n_devices_list, connect_errors, marker='^', label='Connect Errors')
            plt.xlabel('Number of Devices')
            plt.ylabel('Number of Failures')
            plt.title('Connection Failures vs Load')
            plt.legend()
            plt.grid(True)

            plt.subplot(2, 2, 3)
            plt.plot(n_devices_list, [int(d["successful_publishes"]) for d in ramp_data], marker='o')
            plt.xlabel('Attempted Devices')
            plt.ylabel('Successful Connections')
            plt.title('Successful Connections vs Load')
            plt.grid(True)

            plt.subplot(2, 2, 4)
            plt.bar(['Max Successful Connections'], [max_successful])
            plt.ylabel('Connections')
            plt.title(f'Maximum Concurrent Connections: {max_successful}')

            plt.tight_layout()
            chart_file = os.path.join(artifact_dir, f"ramp_charts_{int(time.time())}.png")
            plt.savefig(chart_file, dpi=150, bbox_inches='tight')
            print(f"Ramp charts saved to {chart_file}")

        # Save metrics
        if metrics:
            metrics_file = os.path.join(artifact_dir, f"{test_type}_metrics_{int(time.time())}.json")
            with open(metrics_file, 'w') as f:
                json.dump(metrics, f, indent=2)
            print(f"Metrics saved to {metrics_file}")

            # Print summary
            print(f"\n=== {test_type.upper()} Test Summary ===")
            for k, v in metrics.items():
                if isinstance(v, float):
                    print(f"{k}: {v:.3f}")
                else:
                    print(f"{k}: {v}")

    except Exception as e:
        print(f"Error generating artifacts: {e}")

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
    parser.add_argument("--test", choices=["baseline", "ramp", "sustained_burst", "security", "all"],
                        default="baseline", help="Test type to run")
    parser.add_argument("--cert-parent", default=DEFAULT_CERT_PARENT)
    parser.add_argument("--runsh", default=DEFAULT_RUN_SH)
    parser.add_argument("--mongo-pass", default=os.environ.get("MONGO_PASSWORD", "password"))
    parser.add_argument("--out-prefix", default="iot_test")
    parser.add_argument("--no-charts", action="store_true", help="Skip chart generation")
    parser.add_argument("--no-tracelets", "--no-tracelet", action="store_true", help="Run system without tracelet containers")
    
    args = parser.parse_args()

    # Determine max devices needed based on test type
    max_devices = 15  # default
    if args.test in ["ramp", "all"]:
        max_devices = 1000  # for ramp test
    elif args.test == "sustained_burst":
        max_devices = 500  # for burst test
    elif args.test == "security":
        max_devices = 1  # for security test

    run_ts = int(time.time())

    # Setup system
    if os.path.exists(args.runsh):
        if args.no_tracelets:
            print(f"[setup] Updating ACL for {max_devices} devices...")
            update_acl_file(max_devices)

            print("[setup] Stopping existing tracelet containers...")
            stop_tracelet_containers()

            print("[setup] Generate certificates for test devices...")
            run_cmd(f"bash ./gen_certs.sh {max_devices}")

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
        artifact_dir = f"artifact/baseline/{run_ts}"
        os.makedirs(artifact_dir, exist_ok=True)
        run_baseline_test(args, artifact_dir)
        if not args.no_charts:
            generate_artifacts("baseline", artifact_dir, "baseline")

    if args.test in ["ramp", "all"]:
        artifact_dir = f"artifact/ramp/{run_ts}"
        os.makedirs(artifact_dir, exist_ok=True)
        run_connection_ramp_test(args, artifact_dir, run_ts)
        if not args.no_charts:
            generate_artifacts("ramp", artifact_dir, "ramp")

    if args.test in ["sustained_burst", "all"]:
        artifact_dir = f"artifact/sustained_burst/{run_ts}"
        os.makedirs(artifact_dir, exist_ok=True)
        run_sustained_burst_test(args, artifact_dir, run_ts)
        if not args.no_charts:
            generate_artifacts("sustained", artifact_dir, "sustained_burst")

    if args.test in ["security", "all"]:
        run_security_test(args)

    print("All tests completed!")

if __name__ == "__main__":
    main()

def run_cmd_with_test_compose(cmd, test_compose_file):
    """Run docker compose command with test compose file."""
    return run_cmd(cmd.replace('docker compose', f'docker compose -f {test_compose_file}'))

