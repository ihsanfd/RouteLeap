# SPDX-License-Identifier: AGPL-3.0-only
"""Small descriptive test for integration.py's private veth echo peer only.

A is disconnected, B has an active tunnel to a different destination. This
measures the whole local echo path, including Python peer and VM scheduling.
It cannot estimate WAN or real-game performance or prove equal latency.
"""
import json
import secrets
import socket
import statistics
import time

ORDERS = ('AB', 'BA', 'AB', 'BA', 'AB')
WARMUP = 8
COUNT = 128


def sample(destination, source, ingress):
    nonce = secrets.token_hex(12)
    values = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        udp.connect(destination)
        if udp.getsockname()[0] != source:
            raise AssertionError('Control socket is not on its direct source address')
        for seq in range(WARMUP + COUNT):
            packet = f'{nonce}-{seq:04d}'.encode('ascii')
            start = time.monotonic_ns()
            try:
                sent = udp.send(packet)
                response = udp.recv(1024)
            except OSError as error:
                raise AssertionError(f'Control UDP failed at sequence {seq}; no retries') from error
            elapsed = time.monotonic_ns() - start
            if sent != len(packet) or json.loads(response) != [source, ingress, packet.decode('ascii')]:
                raise AssertionError(f'Wrong control source, peer ingress or sequence at {seq}')
            if seq >= WARMUP:
                values.append(elapsed)
            # Idle between packets; no load generation or timed setup costs.
            time.sleep(0.003)
    return values


def summary(samples):
    if len(samples) != COUNT or any(ns <= 0 for ns in samples):
        raise AssertionError('Incomplete or invalid UDP latency block')
    ordered = sorted(samples)
    rank = (95 * len(samples) + 99) // 100
    return statistics.median(ordered), ordered[rank - 1]


def paired(phase, destination, source, ingress):
    deltas = []
    for number, order in enumerate(ORDERS, 1):
        blocks = {}
        for state in order:
            with phase(state == 'B'):
                blocks[state] = summary(sample(destination, source, ingress))
        a, b = blocks['A'], blocks['B']
        diff = (b[0] - a[0], b[1] - a[1])
        deltas.append(diff)
        print(f'Unselected UDP RTT pair {number} {order} (us, median/p95): '
              f'A {a[0]/1000:.3f}/{a[1]/1000:.3f}, B {b[0]/1000:.3f}/{b[1]/1000:.3f}, '
              f'B-A {diff[0]/1000:+.3f}/{diff[1]/1000:+.3f}', flush=True)
    med, p95 = (statistics.median(column) / 1000 for column in zip(*deltas))
    total = len(ORDERS) * 2 * COUNT
    print(f'PASS: unselected direct UDP path and delivery {total}/{total} timed echoes; '
          f'{WARMUP} verified warm-ups excluded per block. A disconnected, B connected. '
          f'Median of 5 paired B-A differences: median RTT {med:+.3f} us, p95 RTT {p95:+.3f} us. '
          'Isolated veth, Python echo and VM scheduling only; no performance verdict.', flush=True)
