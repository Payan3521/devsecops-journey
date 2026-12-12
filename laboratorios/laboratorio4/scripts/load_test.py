#!/usr/bin/env python3
"""Genera carga HTTP segura y configurable contra el Laboratorio 4.

Por defecto hace solo 200 peticiones. No intenta tumbar la maquina: el
objetivo es medir el crecimiento de la cache, el uso de heap y el estado de
los recursos. Usa --entries para subir el volumen de forma consciente.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def call(url: str, body: bytes | None = None, timeout: float = 10.0) -> tuple[int, str]:
    method = "POST" if body is not None else "GET"
    request = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def get_stats(base_url: str, timeout: float) -> dict:
    status, body = call(f"{base_url}/api/stats", timeout=timeout)
    if status != 200:
        raise RuntimeError(f"/api/stats respondio {status}: {body}")
    return json.loads(body)


def build_path(mode: str, index: int, args: argparse.Namespace) -> str:
    if mode == "search":
        suffix = "a" * 32
        query = urllib.parse.quote(f"consulta-{index}-{suffix}")
        return f"/api/search?q={query}"
    if mode == "export":
        return f"/api/export?id=recurso-{index}"
    if mode == "process":
        return f"/api/process?n={args.iterations}"
    if mode == "slow":
        return f"/api/slow?ms={args.delay_ms}"
    if mode == "upload":
        return "/api/upload"
    raise ValueError(f"modo desconocido: {mode}")


def default_entries(mode: str) -> int:
    if mode in {"process", "slow", "upload"}:
        return 20
    return 200


def main() -> int:
    parser = argparse.ArgumentParser(description="Carga HTTP segura para el Laboratorio 4")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080",
                        help="URL base (vulnerable 8080, fixed 8081)")
    parser.add_argument("--mode", choices=["search", "export", "process", "slow", "upload", "mixed"],
                        default="search", help="tipo de peticion")
    parser.add_argument("--entries", type=int, default=None,
                        help="numero de peticiones (por defecto 200; 20 en process/slow/upload)")
    parser.add_argument("--iterations", type=int, default=50_000,
                        help="valor de n para /api/process")
    parser.add_argument("--delay-ms", type=int, default=10,
                        help="valor de ms para /api/slow")
    parser.add_argument("--payload-kb", type=int, default=4,
                        help="tamano del cuerpo para /api/upload")
    parser.add_argument("--pause", type=float, default=0.0,
                        help="pausa entre peticiones en segundos")
    parser.add_argument("--timeout", type=float, default=15.0,
                        help="timeout por peticion en segundos")
    args = parser.parse_args()

    entries = args.entries if args.entries is not None else default_entries(args.mode)
    if entries <= 0:
        parser.error("--entries debe ser > 0")
    if args.iterations <= 0:
        parser.error("--iterations debe ser > 0")

    base = args.base_url.rstrip("/")
    payload = b"A" * (args.payload_kb * 1024)

    try:
        before = get_stats(base, args.timeout)
    except Exception as error:
        print(f"ERROR: no se pudo consultar {base}/api/stats: {error}", file=sys.stderr)
        print("Arranca el servidor correspondiente antes de ejecutar la carga.", file=sys.stderr)
        return 2

    modes = ["search", "export", "process", "slow", "upload"] if args.mode == "mixed" else [args.mode]
    statuses: dict[int, int] = {}
    errors: list[str] = []
    started = time.perf_counter()

    for index in range(entries):
        mode = modes[index % len(modes)]
        path = build_path(mode, index, args)
        body = payload if mode == "upload" else None
        status, response = call(base + path, body=body, timeout=args.timeout)
        statuses[status] = statuses.get(status, 0) + 1
        if status >= 400:
            errors.append(f"{mode} -> {status}: {response[:160]}")
        if args.pause > 0:
            time.sleep(args.pause)

    elapsed = time.perf_counter() - started
    after = get_stats(base, args.timeout)

    def value(stats: dict, key: str) -> object:
        return stats.get(key, "-")

    print("=== Laboratorio 4: carga HTTP ===")
    print(f"base_url={base} mode={args.mode} entries={entries} elapsed={elapsed:.2f}s")
    print(f"status={dict(sorted(statuses.items()))}")
    print(f"throughput={entries / elapsed:.1f} req/s" if elapsed > 0 else "throughput=n/a")
    print("--- antes ---")
    print(f"cacheEntries={value(before, 'cacheEntries')} cacheEstimatedBytes={value(before, 'cacheEstimatedBytes')}")
    print(f"openStreams={value(before, 'openStreams')} heapUsedBytes={value(before, 'heapUsedBytes')}")
    print("--- despues ---")
    print(f"cacheEntries={value(after, 'cacheEntries')} cacheEstimatedBytes={value(after, 'cacheEstimatedBytes')}")
    print(f"openStreams={value(after, 'openStreams')} heapUsedBytes={value(after, 'heapUsedBytes')}")
    print(f"cacheMaxEntries={value(after, 'cacheMaxEntries')} maxKeyLength={value(after, 'maxKeyLength')}")
    print(f"cpuMaxIterations={value(after, 'cpuMaxIterations')} payloadMaxBytes={value(after, 'payloadMaxBytes')}")
    print(f"delayMaxMs={value(after, 'delayMaxMs')} requestTimeoutMs={value(after, 'requestTimeoutMs')}")

    if errors:
        print(f"--- errores ({len(errors)}) ---")
        for error in errors[:10]:
            print(error)
        if len(errors) > 10:
            print(f"... {len(errors) - 10} mas")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
