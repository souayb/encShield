"""Exercise the actual spawned capture process with a synthetic driver only."""
import multiprocessing
import os
from pathlib import Path
import tempfile
import time

import numpy as np

import facelock as fl


class SyntheticCapture:
    def __init__(self, mode):
        self.mode = mode
        self.reads = 0

    def read(self):
        self.reads += 1
        if self.mode == "live" and self.reads == 2:
            time.sleep(0.4)  # Hold the duplicated frame while the parent checks the timestamp.
        if self.mode == "stall" and self.reads > 1:
            time.sleep(60)
        frame = np.full((480, 640, 3), 60 + self.reads % 20, np.uint8)
        frame[:, 320:] = 160
        return True, frame

    def release(self):
        pass


def simulated_open(camera, *, attempts, warmup):
    assert attempts == 1 and not warmup
    folder = Path(os.environ["FACELOCK_SIMULATOR"])
    mode = (folder / "mode").read_text()
    with (folder / "opens").open("a") as log:
        print(camera, file=log)
    if mode == "hang":
        time.sleep(60)
    if mode == "offline":
        return None
    return SyntheticCapture(mode)


def wait_until(condition, seconds=45):
    until = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < until, condition
        time.sleep(0.02)


def simulate(folder):
    os.environ["FACELOCK_SIMULATOR"] = str(folder)
    mode, log = folder / "mode", folder / "opens"
    log.touch()
    feed = fl.CameraFeed(isolated=True, opener=simulated_open)
    try:
        # Keep the first open stuck while a retry recovers on the same camera.
        mode.write_text("hang")
        feed.request(None, standby=1)
        wait_until(lambda: multiprocessing.active_children())
        time.sleep(0.25)
        assert not log.read_text() and feed.snapshot() == (None, None, "off")
        feed.request(1)
        wait_until(lambda: log.read_text().splitlines() == ["1"])
        mode.write_text("stall")
        assert feed.snapshot() == (None, None, "starting")
        wait_until(lambda: len(log.read_text().splitlines()) >= 2)
        assert feed.snapshot()[2] in ("starting", "live")
        wait_until(lambda: feed.snapshot()[2] == "live")
        first = feed.snapshot()[1]
        assert log.read_text().splitlines() == ["1", "1"]
        # The second worker stalls after one good read. Reopen without
        # publishing an old frame or granting another startup allowance.
        mode.write_text("live")
        wait_until(lambda: feed.snapshot()[2] == "open or read failed")
        assert feed.snapshot()[1] == first
        wait_until(lambda: feed.snapshot()[2] == "repeated frame")
        assert feed.snapshot()[0] is None and feed.snapshot()[1] == first
        wait_until(lambda: feed.snapshot()[2] == "live" and feed.snapshot()[1] > first)
        assert log.read_text().splitlines() == ["1", "1", "1"]
        feed.request(None)
        wait_until(lambda: not multiprocessing.active_children())
        assert feed.snapshot() == (None, None, "off")

        mode.write_text("hang")
        feed.request(2)
        wait_until(lambda: "2" in log.read_text().splitlines())
        feed.request(None)
        wait_until(lambda: not multiprocessing.active_children(), 3)
        assert feed.snapshot() == (None, None, "off")
        mode.write_text("offline")
        feed.request(1)
        wait_until(lambda: feed.snapshot()[2] == "open or read failed")
        assert feed.snapshot() == (None, None, "open or read failed")
    finally:
        feed.request(None)
        wait_until(lambda: not multiprocessing.active_children())
    print("simulated blocked open, stalled read, same-camera recovery, cancellation and open failure ok")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="facelock-sim-") as root:
        simulate(Path(root))
