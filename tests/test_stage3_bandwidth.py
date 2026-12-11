"""Stage 3 Tests: Token Bucket Bandwidth Limiter Accuracy & Persistence."""

import time

from engine.token_bucket import BandwidthLimiter


def _simulate_stream(limiter: BandwidthLimiter, mac: str, direction: str, pkt_bytes: int, duration_sec: float, offered_pps: int):
    """Simulate a steady offered load over virtual timestamps to measure shaped/policed rate."""
    t = 1000.0
    dt = 1.0 / offered_pps
    forwarded_bytes = 0
    delayed_count = 0
    dropped_count = 0
    steps = int(duration_sec * offered_pps)

    for _ in range(steps):
        res = limiter.evaluate(mac, direction, pkt_bytes, packet={"bytes": pkt_bytes}, now=t)
        if res == "allow":
            forwarded_bytes += pkt_bytes
        elif res == "delay":
            delayed_count += 1
            forwarded_bytes += pkt_bytes
        else:
            dropped_count += 1
        t += dt

    achieved_kbps = (forwarded_bytes * 8.0) / duration_sec / 1000.0
    return achieved_kbps, delayed_count, dropped_count


def test_token_bucket_delay_mode_accuracy():
    limiter = BandwidthLimiter(mode="delay", max_queue_packets_per_dir=64, max_delay_sec=0.15)
    mac = "AA:BB:CC:DD:EE:01"
    # Set 2000 kbps (2 Mbps) download limit, offer ~10 Mbps (850 pps * 1500B)
    limiter.set_device_limit(mac, dl_limit_kbps=2000, ul_limit_kbps=512, now=1000.0)

    achieved_dl, delayed, dropped = _simulate_stream(
        limiter, mac, "dl", pkt_bytes=1500, duration_sec=5.0, offered_pps=850
    )
    assert delayed > 0
    assert dropped > 0
    # Steady-state shaped + tail-dropped throughput must stay closely around 2000 kbps (±8%)
    assert 1840 <= achieved_dl <= 2160, f"Achieved DL {achieved_dl:.1f} kbps outside tolerance"


def test_token_bucket_drop_mode_accuracy():
    limiter = BandwidthLimiter(mode="drop")
    mac = "AA:BB:CC:DD:EE:02"
    limiter.set_device_limit(mac, dl_limit_kbps=1000, ul_limit_kbps=500, now=1000.0)

    achieved_ul, delayed, dropped = _simulate_stream(
        limiter, mac, "ul", pkt_bytes=1250, duration_sec=5.0, offered_pps=300
    )
    assert delayed == 0
    assert dropped > 0
    assert 460 <= achieved_ul <= 540, f"Achieved UL {achieved_ul:.1f} kbps outside tolerance"


def test_token_bucket_unlimited_and_default_limit():
    limiter = BandwidthLimiter(mode="drop", default_dl_kbps=1500, default_ul_kbps=750)
    # Unknown MAC inherits default limit
    mac_new = "11:22:33:44:55:99"
    achieved, _, dropped = _simulate_stream(
        limiter, mac_new, "dl", pkt_bytes=1500, duration_sec=3.0, offered_pps=500
    )
    assert dropped > 0
    assert 1350 <= achieved <= 1650

    # Explicit Unlimited (None) passes 100% of packets
    limiter.set_device_limit(mac_new, dl_limit_kbps=None, ul_limit_kbps=None)
    achieved_unlim, _, dropped_unlim = _simulate_stream(
        limiter, mac_new, "dl", pkt_bytes=1500, duration_sec=1.0, offered_pps=500
    )
    assert dropped_unlim == 0
    assert achieved_unlim == 6000.0


def test_shaper_release_thread_delivers_delayed_packets():
    sent = []
    limiter = BandwidthLimiter(
        mode="delay",
        max_queue_packets_per_dir=32,
        max_delay_sec=0.2,
        release_callback=lambda pkt: sent.append(pkt),
    )
    limiter.start()
    try:
        mac = "AA:BB:CC:DD:EE:03"
        now = time.monotonic()
        limiter.set_device_limit(mac, dl_limit_kbps=1000, ul_limit_kbps=None, now=now)
        # Drain initial bucket
        for i in range(20):
            limiter.evaluate(mac, "dl", 1500, packet=f"pkt-{i}", now=time.monotonic())
        time.sleep(0.18)
        assert len(sent) >= 1
    finally:
        limiter.stop()
