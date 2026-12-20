"""Measure a multi-process fixture gateway and model inference capacity."""
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from math import ceil
from statistics import median
from time import perf_counter_ns, process_time_ns
import os

from gateway.model_gateway import FixtureAdapter, Gateway, GatewayError, Request


def worker(count, worker_id):
    gate = Gateway({"primary": FixtureAdapter("primary"), "offline": FixtureAdapter("offline")})
    samples, dollars, denied = [], 0.0, 0
    cpu = process_time_ns()
    for i in range(count):
        tenant = f"tenant-{worker_id}-{i % 8}"
        expected_deny = i % 8 == 0
        report = Request(tenant, "analyst", "restricted" if expected_deny else "internal",
                         "fictional technical reference", 16)
        start = perf_counter_ns()
        try:
            result = gate.execute(report)
        except GatewayError as error:
            if not expected_deny or str(error) != "policy_denied":
                raise
            denied += 1
        else:
            if expected_deny:
                raise AssertionError("Restricted request reached a mock provider")
            dollars += result["estimated_cost_usd"]
        samples.append((perf_counter_ns() - start) / 1e6)
    return samples, dollars, denied, (process_time_ns() - cpu) / 1e9, os.getpid()


def load_test():
    reports = []
    for processes in (1, 2, 4):
        with ProcessPoolExecutor(max_workers=processes) as pool:
            start = perf_counter_ns()
            rows = list(pool.map(worker, repeat(512, 4), range(4)))
            elapsed = (perf_counter_ns() - start) / 1e9
        latencies = sorted(value for row in rows for value in row[0])
        denied = sum(row[2] for row in rows)
        if len(latencies) != 2048 or denied != 256:
            raise AssertionError("Concurrency fixture missed policy expectations")
        reports.append({"pool_size": processes, "observed_workers": len({row[4] for row in rows}),
                        "attempts": len(latencies), "denials": denied,
                        "wall_seconds_including_startup": elapsed,
                        "attempts_per_second": len(latencies) / elapsed,
                        "service_p50_ms": median(latencies), "service_p95_ms": latencies[ceil(.95 * len(latencies)) - 1],
                        "worker_cpu_seconds": sum(row[3] for row in rows),
                        "gateway_pricecard_estimate_usd": round(sum(row[1] for row in rows), 6)})
    return {"scope": "local process fan-out; mock gateway service latency plus separate wall throughput",
            "runs": reports, "multi_host_or_live_model": "pending"}


def inference(cuda=False, batches=(1, 8, 32)):
    if cuda:
        import torch
        if not torch.cuda.is_available():
            raise RuntimeError("CUDA lane requested but a CUDA device is unavailable")
        device = torch.device("cuda")
        with torch.inference_mode():
            weights = torch.full((64, 16), 0.03125, device=device)
            rows = []
            for batch in batches:
                sample = torch.ones((batch, 64), device=device)
                expected = sample @ weights
                torch.cuda.synchronize()
                torch.cuda.reset_peak_memory_stats()
                start = perf_counter_ns()
                for _ in range(50):
                    output = sample @ weights
                torch.cuda.synchronize()
                elapsed = (perf_counter_ns() - start) / 1e9
                if not torch.equal(output, expected) or output[0, 0].item() != 2:
                    raise AssertionError("CUDA inference correctness failed")
                rows.append({"batch": batch, "samples": batch * 50, "seconds": elapsed,
                             "samples_per_second": batch * 50 / elapsed,
                             "peak_allocated_bytes": torch.cuda.max_memory_allocated()})
        return {"device": torch.cuda.get_device_name(device), "rows": rows}
    rows = []
    for batch in batches:
        features = [[1.0] * 64 for _ in range(batch)]
        start = perf_counter_ns()
        for _ in range(50):
            output = [[sum(item * 0.03125 for item in row) for _ in range(16)] for row in features]
        elapsed = (perf_counter_ns() - start) / 1e9
        if any(value != 2 for row in output for value in row):
            raise AssertionError("CPU inference correctness failed")
        rows.append({"batch": batch, "samples": batch * 50, "seconds": elapsed,
                     "samples_per_second": batch * 50 / elapsed})
    return {"device": "CPU", "rows": rows, "accelerator_validation": "pending"}


def finops(load, benchmark, hourly_rate):
    if not 0 <= hourly_rate <= 1000:
        raise ValueError("Expected a finite hourly USD scenario")
    baseline = load["runs"][0]
    optimized = min(benchmark["rows"], key=lambda row: row["seconds"] / row["samples"])
    return {"scope": "synthetic linear inference and measured gateway worker CPU seconds",
            "measured_inference_seconds": sum(row["seconds"] for row in benchmark["rows"]),
            "gateway_cpu_seconds": baseline["worker_cpu_seconds"],
            "best_measured_batch": optimized["batch"],
            "scenario_hourly_usd": hourly_rate,
            "modeled_usd_per_million_samples": hourly_rate / 3600 * 1e6 / optimized["samples_per_second"],
            "actual_provider_usage_usd": 0, "actual_runner_invoice": "unavailable",
            "forecast_slo": "Validate memory, tail latency and sustained availability before using peak batch results"}
