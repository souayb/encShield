"""Self-check: python test_facelock.py   (no camera, no models; data goes to a temporary folder)"""
import os
import tempfile
import threading
import time
from types import SimpleNamespace

os.environ["FACELOCK_HOME"] = tempfile.mkdtemp(prefix="facelock-test-")

import numpy as np

import facelock as fl
from facelock import DEFAULTS, best_threshold, frontal, newcomers, offender, pick_owner, pose


def face(nose_x, nose_y):
    # x, y, w, h, right eye, left eye, nose, right mouth, left mouth, score
    return np.array([0, 0, 120, 120, 40, 50, 80, 50, nose_x, nose_y, 45, 90, 75, 90, 0.95], np.float32)


assert abs(pose(face(60, 72))[0]) < 0.01 and 0.5 < pose(face(60, 72))[1] < 0.6
assert frontal(face(60, 72), DEFAULTS)
assert not frontal(face(80, 72), DEFAULTS)   # turned sideways
assert not frontal(face(60, 88), DEFAULTS)   # looking down


def box(x, y):
    return np.array([x, y, 120, 120], np.float32)


cfg = DEFAULTS
# Owner recognised clearly, then covers face (unclear) in the same spot -> still the owner, no newcomer.
assert pick_owner([box(100, 100)], [0.6], None, cfg) == 0
assert pick_owner([box(110, 105)], [None], box(100, 100), cfg) == 0
assert pick_owner([box(110, 105)], [0.1], box(100, 100), cfg) is None
assert newcomers([None], 0, cfg) == []
# A second face elsewhere while the owner is tracked -> newcomer, clear (0.1) or unclear (None).
assert pick_owner([box(110, 105), box(400, 100)], [None, 0.1], box(100, 100), cfg) == 0
assert newcomers([None, 0.1], 0, cfg) == [0.1]
assert newcomers([0.05, None], 0, cfg) == [None]
# Nobody tracked and the face cannot be checked -> newcomer (unclear).
assert pick_owner([box(100, 100)], [None], None, cfg) is None
assert newcomers([None], None, cfg) == [None]
# The photo kept for a lock is the clearest stranger's, never the allowed person's.
assert offender([0.6, 0.2, 0.1, None], 0, cfg) == 2
assert offender([0.6, None], 0, cfg) == 1
assert offender([0.6], 0, cfg) is None
print("matching ok")

assert best_threshold([0.6, 0.7, 0.8], [0.1, 0.2]) == 0.6
assert best_threshold([0.3, 0.5], [0.2, 0.4]) in (0.3, 0.5)


# ---------- people, models, lock review (fake embedder: a crop's embedding depends on its brightness) ----------
class FakeEngine:
    def embed_crop(self, crop, model=None):
        v = np.array([float(crop.mean()), 100.0, 3.0 if model == "mine" else 1.0], np.float32)
        return v / np.linalg.norm(v)


def refused(fn, *a):
    """True if the command refused (it prints a JSON error and exits)."""
    try:
        fn(*a)
    except SystemExit:
        return True
    return False


def unit(*v):
    v = np.array(v, np.float32)
    return v / np.linalg.norm(v)


def ns(**kw):
    return SimpleNamespace(**{"target": None, "value": None, "person": None, "stranger": False, "name": None, **kw})


# Version 1 data (owner.npy) becomes the person "Owner", once.
np.save(fl.OWNER_FILE, np.array([unit(1, 0, 0), unit(0.9, 0.1, 0)]))
fl.migrate_v1()
fl.migrate_v1()
assert fl.people() == ["Owner"] and len(fl.person_samples("Owner", "sface")) == 2

# Names become folder names: nothing that could leave the people folder.
for bad in ("..", "a/b", "a\\b", "", "x" * 41, "con.", ".hidden"):
    assert refused(fl.check_name, bad), bad
assert fl.check_name(" Aminata D ") == "Aminata D"

# A second person, with crops kept so a model added later can embed them.
crops = [np.full((112, 112, 3), b, np.uint8) for b in (10, 20, 30)]
fl.add_crops(FakeEngine(), "Aminata", crops, ["sface"])
assert len(fl.person_crops("Aminata")) == 3 and len(fl.person_samples("Aminata", "sface")) == 3
allowed, names = fl.allowed_samples("sface")
assert allowed.shape == (5, 3) and names == ["Aminata"] * 3 + ["Owner"] * 2

# Adding a model re-embeds the kept crops; people without crops (version 1 data) have none for it.
cfg = dict(fl.load_config(), models={"mine": {"path": "x.onnx", "threshold": 0.4, "dim": 3}})
fl.save_config(cfg)
assert fl.reembed(FakeEngine(), "mine") == {"Aminata": 3, "Owner": 0}
assert len(fl.person_samples("Aminata", "mine")) == 3 and len(fl.person_samples("Owner", "mine")) == 0
# Too few samples for that model would lock everyone: switching is refused.
assert refused(fl.cmd_model_use, cfg, ns(target="mine")) and fl.active_model(fl.load_config()) == "sface"
assert fl.runtime_config(dict(cfg, model="mine"))["match_threshold"] == 0.4
assert fl.runtime_config(dict(cfg, model="gone"))["match_threshold"] == cfg["match_threshold"]

# Locks: the record always, the photo only when allowed, and photos expire.
now = time.time()
crop = np.full((112, 112, 3), 90, np.uint8)
with_photo = fl.record_lock(cfg, "clear", 0.21, "sface", crop, unit(0.8, 0.2, 0), now - 3)
no_photo = fl.record_lock(dict(cfg, keep_lock_photos=False), "clear", 0.11, "sface", crop, unit(0, 0, 1), now - 2)
unclear = fl.record_lock(dict(cfg, keep_lock_photos=False), "unclear", None, "sface", None, None, now - 1)
events = {e["id"]: e for e in fl.list_events()}
assert [events[i]["has_photo"] for i in (with_photo, no_photo, unclear)] == [True, False, False]
assert [events[i]["can_teach"] for i in (with_photo, no_photo, unclear)] == [True, True, False]
assert "embedding" not in events[with_photo]
unclear_photo = fl.record_lock(cfg, "unclear", None, "sface", crop, now=now)
assert fl.list_events()[0]["has_photo"] and not fl.list_events()[0]["can_teach"]
fl.cmd_label(cfg, ns(target=unclear_photo, person="Owner"))
assert len(fl.person_samples("Owner", "sface")) == 2
assert refused(fl.event_path, "..\\..\\config") and refused(fl.read_event, "20200101-000000-000")

fl.purge_events(cfg, now + 6 * 86400)
assert os.path.exists(fl.event_path(with_photo, "jpg"))
fl.purge_events(cfg, now + 8 * 86400)          # photo_days = 7
assert not os.path.exists(fl.event_path(with_photo, "jpg")) and os.path.exists(fl.event_path(with_photo))

# "It was me" teaches FaceLock from the stored numbers when no photo is kept.
fl.cmd_label(cfg, ns(target=with_photo, person="Owner"))
assert len(fl.person_samples("Owner", "sface")) == 3 and fl.read_event(with_photo)["label"] == "Owner"
assert refused(fl.cmd_label, cfg, ns(target=with_photo, stranger=True))   # already labelled
# A stranger only adds numbers for threshold tuning, never a sample.
fl.cmd_label(cfg, ns(target=no_photo, stranger=True))
assert np.load(fl.P("strangers", "sface.npy")).shape == (1, 3) and len(fl.allowed_samples("sface")[0]) == 6
# An unclear face (covered or turned) is a bad sample: labelled, not learned.
fl.cmd_label(cfg, ns(target=unclear, person="Owner"))
assert len(fl.person_samples("Owner", "sface")) == 3

# False locks: labelled as an allowed person, or unlabelled but followed by a quick sign-in.
assert fl.is_false_lock({"label": "Owner"}) and not fl.is_false_lock({"label": "stranger", "signin_after": 2})
assert fl.is_false_lock({"label": None, "signin_after": 4}) and not fl.is_false_lock({"label": None, "signin_after": None})

# Quality: allowed people score high against their own samples, the stranger low.
q = fl.evaluate_model(cfg, "sface")
assert q["samples"] == 6 and q["strangers"] == 1 and q["you"]["median"] > 0.9 and q["others"]["accepted"] == 0.0
assert q["suggested"] is None   # needs at least 5 labelled strangers

# Settings are clamped; the threshold belongs to the model in use.
fl.cmd_set(fl.load_config(), ns(target="threshold", value="0.28"))
fl.cmd_set(fl.load_config(), ns(target="photo_days", value="999"))
cfg = fl.load_config()
assert cfg["match_threshold"] == 0.28 and cfg["photo_days"] == 30
assert refused(fl.cmd_set, cfg, ns(target="model", value="x")) and refused(fl.cmd_set, cfg, ns(target="threshold", value="abc"))

# Old settings inherit the default triggers, and a rules save validates the entire change.
def rule_request(cfg, **changes):
    model = fl.active_model(cfg)
    previous = fl.detection_rules(cfg, fl.model_specs(cfg)[model]["threshold"])
    return ns(target=fl.json.dumps({"model": model, "previous": previous, "rules": dict(previous, **changes)}))


assert cfg["lock_on_clear_face"] and cfg["lock_on_unverified_face"]
invalid = rule_request(cfg, min_face_width=0, lock_on_clear_face=False)
assert refused(fl.cmd_save_rules, cfg, invalid) and fl.load_config()["lock_on_clear_face"]
assert refused(fl.cmd_save_rules, cfg, rule_request(cfg, check_interval_sec=float("nan")))
assert refused(fl.cmd_save_rules, cfg, rule_request(cfg, trust_after_signins=1))
assert refused(fl.cmd_save_rules, cfg, rule_request(cfg, camera_loss_sec=0))
assert refused(fl.cmd_save_rules, cfg, rule_request(cfg, lock_on_camera_loss=1))
assert cfg["lock_on_unverified_input"] is False
assert refused(fl.cmd_save_rules, cfg, rule_request(cfg, lock_on_unverified_input=1))
assert not fl.usable_frame(None) and not fl.usable_frame(np.zeros((48, 64, 3), np.uint8))
for level in (1, 50, 180, 255):
    covered = np.full((48, 64, 3), level, np.uint8)
    covered[0, 0] = 100
    assert not fl.usable_frame(covered), "one bright pixel or a bright shutter cannot count as video"
test_frame = np.full((48, 64, 3), 90, np.uint8)
test_frame[:, 32:] = 160
assert fl.usable_frame(test_frame)


def test_camera_feed():
    # Exercise the actual capture thread. Never open a device, even on failure.
    from unittest.mock import patch
    first_read = threading.Event()
    send_frame = threading.Event()
    released = threading.Event()

    class FakeCapture:
        def read(self):
            first_read.set()
            if not send_frame.wait(3):
                return False, None
            return True, np.zeros_like(test_frame)

        def release(self):
            released.set()

    with patch.object(fl, "open_camera", return_value=FakeCapture()) as opened:
        feed = fl.CameraFeed(isolated=False)
        try:
            feed.request(1)
            assert first_read.wait(2)
            opened.assert_called_once_with(1, attempts=1, warmup=False)
            assert feed.snapshot() == (None, None, "starting")
            send_frame.set()
            deadline = time.monotonic() + 2
            while feed.snapshot()[2] == "starting" and time.monotonic() < deadline:
                time.sleep(0.01)
            assert feed.snapshot() == (None, None, "dark or uniform")
        finally:
            feed.request(None)
            send_frame.set()
            assert released.wait(2)
        assert feed.snapshot() == (None, None, "off")


test_camera_feed()
check = fl.TypingCheck()
check.start(1)
check.start(1.9)
for scores in ([], [None], [0.1], [0.8, None], [0.8, 0.1], [float("nan")]):
    check.verify(1.95, scores, cfg)
    assert check.expired(2), "missing or unverified faces must not clear the deadline"
check.verify(1, [0.8], cfg)
assert check.expired(2), "cached match before a key cannot grant access"
check.verify(1.95, [0.8, 0.9], cfg)
assert check.since is None
custom = dict(cfg, model="mine")
save = rule_request(custom, threshold=0.44, min_face_width=110)
fl.cmd_save_rules(custom, save)
saved = fl.load_config()
assert saved["models"]["mine"]["threshold"] == 0.44 and saved["match_threshold"] == 0.28
assert saved["min_face_width"] == 110 and saved["photo_days"] == 30
assert refused(fl.cmd_save_rules, saved, save)
fl.save_config(dict(saved, model="sface", min_face_width=90))
cfg = fl.load_config()

# Removing the last recognisable person would lock everyone out.
fl.cmd_person_remove(cfg, ns(target="Aminata"))
assert fl.people() == ["Owner"] and refused(fl.cmd_person_remove, cfg, ns(target="Owner"))

# Hourly score statistics survive a restart.
s = fl.Stats()
s.add(0.5, now); s.add(0.3, now); s.flush(force=True)
hour = next(iter(fl.Stats().hours.values()))
assert hour == {"checks": 2, "sum": 0.8, "min": 0.3}
print("store ok")

# People can be renamed, but not onto somebody else.
fl.add_crops(FakeEngine(), "Guest", crops[:1], ["sface"])
fl.cmd_person_rename(cfg, ns(target="Guest", value="Aminata"))
assert fl.people() == ["Aminata", "Owner"] and len(fl.person_samples("Aminata", "sface")) == 1
assert refused(fl.cmd_person_rename, cfg, ns(target="Aminata", value="owner")) and refused(fl.cmd_person_rename, cfg, ns(target="Nobody", value="X"))
fl.cmd_set(fl.load_config(), ns(target="camera", value="0"))
fl.cmd_person_remove(cfg, ns(target="Aminata"))


# ---------- enrolment and the monitor loop, with a simulated camera, clock and lock screen ----------
class Stop(BaseException):
    pass


def sim_face(x):
    f = face(60, 72)
    f[[0, 4, 6, 8, 10, 12]] += x
    return f


ME, STRANGER = sim_face(50), sim_face(400)
scene = {"faces": [ME], "locked": False, "locks": 0, "cameras": [], "notified": 0, "frames": True,
         "feed": "working", "active_camera": None}
clock = {"t": time.time()}


class SimEngine:
    """Faces on the left are the enrolled person, faces on the right somebody else."""
    model = "sface"

    def __init__(self, cfg, models=None):
        self.cfg = cfg

    def faces(self, frame):
        return list(scene["faces"])

    def align(self, frame, f):
        return np.full((112, 112, 3), 200 if f[0] < 300 else 20, np.uint8)

    def embed_crop(self, crop, model=None):
        return unit(1, 0, 0) if crop.mean() > 128 else unit(0, 1, 0)

    def embed(self, frame, f):
        return self.embed_crop(self.align(frame, f))


class SimCamera:
    def release(self):
        pass


class SimFeed:
    def __init__(self):
        self.request(None)

    def request(self, camera, *, standby=None):
        scene["standby"] = standby
        scene["active_camera"] = camera
        if camera is not None:
            scene["cameras"].append(camera)
        self.frame, self.last_usable = None, None
        self.status = "starting" if camera is not None else "off"

    def snapshot(self):
        if scene["active_camera"] is None or scene["feed"] in ("starting", "stalled"):
            return self.frame, self.last_usable, self.status
        if scene["feed"] == "missing":
            self.status = "open or read failed"
            return None, self.last_usable, self.status
        self.frame = test_frame.copy() if scene["feed"] == "working" else None
        self.status = "live" if self.frame is not None else "dark or uniform"
        if fl.usable_frame(self.frame):
            self.last_usable = clock["t"]
        return self.frame, self.last_usable, self.status


def sim_open(index):
    scene["cameras"].append(index)
    return SimCamera()


def sim_grab(cap):
    clock["t"] += 0.3
    return np.zeros((480, 640, 3), np.uint8) if scene["frames"] else None


def sim_lock():
    scene["locked"] = True
    scene["locks"] += 1
    return True


def sim_sleep(seconds):
    clock["t"] += seconds
    try:
        next(script)
    except Exception as e:      # a failed check must stop the monitor loop, which swallows exceptions
        raise Stop(repr(e))


fl.time = SimpleNamespace(time=lambda: clock["t"], monotonic=lambda: clock["t"], sleep=sim_sleep,
                          strftime=time.strftime, localtime=time.localtime)
fl.FaceEngine, fl.open_camera, fl.grab, fl.lock_workstation = SimEngine, sim_open, sim_grab, sim_lock
fl.CameraFeed = SimFeed
class SimKeyboard:
    def enable(self, enabled):
        scene["keyboard"] = enabled
        if not enabled:
            scene["key"] = False
        return enabled

    def activity(self):
        return scene.pop("key", False)


fl.KeyboardActivity = SimKeyboard
fl.is_session_locked = lambda: scene["locked"]
fl.monitor_running = lambda: False
fl.start_hotkey_listener = lambda: None
fl.notify = lambda text: scene.update(notified=scene["notified"] + 1, notice=text)
fl.MUTEX_NAME = "Local/FaceLockSelfCheck".replace("/", chr(92))
fl.cv2.imshow = lambda *a: None
fl.cv2.waitKey = lambda *a: -1
fl.cv2.destroyAllWindows = lambda: None

# Enrolment: 25 crops of one face, embedded for every model; a camera without a picture is reported.
fl.cmd_enroll(fl.load_config(), ns(person="Owner", add=False, camera=0))
assert len(fl.person_crops("Owner")) == 25 and len(fl.person_samples("Owner", "sface")) == 25 == len(fl.person_samples("Owner", "mine"))
fl.cmd_enroll(fl.load_config(), ns(person="Owner", add=True, camera=0))
assert len(fl.person_samples("Owner", "sface")) == 50
scene["frames"] = False
assert refused(fl.cmd_enroll, fl.load_config(), ns(person="Owner", add=True, camera=0)) and len(fl.person_samples("Owner", "sface")) == 50
scene["frames"] = True


def monitor_script():
    """What happens in front of the camera, one step per monitor sleep."""
    start = clock["t"]
    before = len(fl.list_events())
    while clock["t"] - start < 15:          # past the just-signed-in period
        yield
    assert scene["locks"] == 0, "the enrolled person alone must not lock"
    scene["faces"] = [ME, STRANGER]
    cfg = fl.load_config()
    fl.cmd_save_rules(cfg, rule_request(cfg, lock_on_clear_face=False, lock_on_unverified_face=False))
    for _ in range(14):
        yield
    assert scene["locks"] == 0, "monitoring with both rules off must never lock"
    cfg = fl.load_config()
    fl.cmd_save_rules(cfg, rule_request(cfg, lock_on_clear_face=True, strikes_to_lock=3))
    for _ in range(2):
        yield
    assert scene["locks"] == 0, "a saved rule starts a fresh count and waits for three checks"
    configured_at = clock["t"]
    while not scene["locked"]:
        assert clock["t"] - configured_at < 5, "a stranger must lock under the newly enabled rule"
        yield
    event = fl.list_events()[0]
    assert len(fl.list_events()) == before + 1 and event["kind"] == "clear" and event["score"] == 0 and event["has_photo"]
    assert fl.cv2.imread(fl.event_path(event["id"], "jpg")).mean() < 60, "the photo is the stranger's face, not the owner's"
    for _ in range(4):
        yield
    assert scene["cameras"] and fl.read_json(fl.STATE_FILE, {})["state"] == "locked"
    scene.update(locked=False, faces=[ME])  # the owner signs back in
    for _ in range(3):
        yield
    assert 3 <= fl.read_event(event["id"])["signin_after"] <= 6
    fl.save_config(dict(fl.load_config(), camera=1))   # camera changed in the app
    for _ in range(40):
        yield
    assert scene["cameras"][-1] == 1 and scene["locks"] == 1
    unclear_face = STRANGER.copy()
    unclear_face[8] += 25
    scene["faces"] = [ME, unclear_face]
    cfg = fl.load_config()
    fl.cmd_save_rules(cfg, rule_request(cfg, lock_on_clear_face=False, lock_on_unverified_face=True,
                                      unclear_strikes_to_lock=4, lock_on_camera_loss=True))
    configured_at = clock["t"]
    while scene["locks"] < 2:
        assert clock["t"] - configured_at < 5, "the unverified rule must work on its own"
        yield
    assert fl.list_events()[0]["kind"] == "unclear"
    for _ in range(2):
        yield
    scene.update(locked=False, faces=[ME, STRANGER])
    unlocked_at = clock["t"]
    yield
    trusted = fl.read_json(fl.STATE_FILE, {})
    assert trusted["state"] == "trusted" and scene["notified"] == 1 and scene["locks"] == 2
    assert scene["active_camera"] is None and not trusted["keyboard_active"]
    assert "All FaceLock rules" in scene["notice"] and "10 minutes" in scene["notice"]
    assert trusted["until"] == unlocked_at + 600

    # All checks stay off for the full pause, even with a closed shutter and typing.
    fl.save_config(dict(fl.load_config(), lock_on_unverified_input=True))
    scene.update(feed="black", faces=[STRANGER])
    for _ in range(10):
        scene["key"] = True
        yield
    assert scene["locks"] == 2 and not scene["keyboard"] and scene["active_camera"] is None
    assert fl.read_json(fl.STATE_FILE, {})["until"] == trusted["until"]
    scene.update(feed="working", faces=[ME])
    clock["t"] = trusted["until"]
    yield
    assert scene["keyboard"] and scene["active_camera"] == 1
    assert fl.read_json(fl.STATE_FILE, {})["state"] == "watching"

    # A brief camera interruption is tolerated, then a stalled driver locks.
    scene["feed"] = "missing"
    for _ in range(10):
        yield
    assert scene["locks"] == 2
    scene["feed"] = "working"
    yield
    scene["feed"] = "stalled"
    start = clock["t"]
    while not scene["locked"]:
        assert clock["t"] - start < 6
        yield
    event = fl.list_events()[0]
    assert clock["t"] - start >= 4
    assert event["kind"] == "camera" and not event["has_photo"] and not event["can_teach"]
    assert refused(fl.cmd_label, cfg, ns(target=event["id"], stranger=True, person=None))
    assert scene["active_camera"] is None
    for _ in range(2):
        yield
    scene.update(locked=False, feed="working")
    for _ in range(8):
        yield
    assert fl.read_json(fl.STATE_FILE, {})["state"] == "watching"
    assert scene["locks"] == 3 and scene["notified"] == 1

    # A manual lock and unlock cannot supply the second FaceLock unlock.
    scene["locked"] = True
    yield
    scene["locked"] = False
    yield
    assert scene["notified"] == 1 and scene["keyboard"]

    # A second camera-only lock counts even if the camera stays covered.
    scene["feed"] = "black"
    start = clock["t"]
    while scene["locks"] < 4:
        assert clock["t"] - start < 6
        yield
    assert fl.list_events()[0]["kind"] == "camera"
    for _ in range(2):
        yield
    scene["locked"] = None
    yield
    assert scene["notified"] == 1, "an unknown session state cannot count as a successful unlock"
    scene["locked"] = False
    for _ in range(10):
        yield
    trusted = fl.read_json(fl.STATE_FILE, {})
    assert trusted["state"] == "trusted" and scene["notified"] == 2 and scene["locks"] == 4
    assert scene["active_camera"] is None and not scene["keyboard"]
    clock["t"] = trusted["until"]
    yield
    assert scene["keyboard"] and scene["locks"] == 4, "camera timeout must start fresh"

    def lock_and_unlock(kind):
        before = scene["locks"]
        start = clock["t"]
        while not scene["locked"]:
            assert clock["t"] - start < (1.5 if kind == "keyboard" else 6), kind
            yield
        assert scene["locks"] == before + 1 and fl.list_events()[0]["kind"] == kind
        yield
        scene["locked"] = False
        yield

    # Different automatic rules share the same unlock counter.
    yield from lock_and_unlock("camera")
    assert scene["notified"] == 2 and scene["keyboard"]
    scene["key"] = True
    yield from lock_and_unlock("keyboard")
    trusted = fl.read_json(fl.STATE_FILE, {})
    assert trusted["state"] == "trusted" and scene["notified"] == 3
    assert not trusted["keyboard_active"] and scene["active_camera"] is None
    clock["t"] = trusted["until"]
    yield

    # A single unlock expires after the window. Two new typing locks then pause all checks.
    scene.update(feed="working", faces=[], key=True)
    yield from lock_and_unlock("keyboard")
    clock["t"] += 601
    scene["key"] = True
    yield from lock_and_unlock("keyboard")
    assert scene["notified"] == 3 and scene["keyboard"]
    scene["key"] = True
    yield from lock_and_unlock("keyboard")
    trusted = fl.read_json(fl.STATE_FILE, {})
    assert trusted["state"] == "trusted" and scene["notified"] == 4
    assert not scene["keyboard"] and scene["active_camera"] is None
    assert 599 <= trusted["until"] - clock["t"] <= 600
    clock["t"] = trusted["until"] - 1
    scene.update(key=True, feed="black")
    yield
    assert not scene["keyboard"] and scene["active_camera"] is None
    yield
    assert scene["keyboard"] and scene["active_camera"] == 1
    assert fl.read_json(fl.STATE_FILE, {})["state"] == "watching"
    print("automatic pause after face, camera, keyboard and mixed unlocks ok")

    # Disable the override to exercise the individual lock cases back to back.
    count = scene["locks"]
    fl.save_config(dict(fl.load_config(), trust_enabled=False, lock_on_unverified_input=False, lock_on_camera_loss=False))
    scene.update(faces=[ME], feed="working")
    for _ in range(5):
        yield
    assert fl.read_json(fl.STATE_FILE, {})["state"] == "watching"
    # This entire section runs with simulated keyboard notifications. No live
    # keyboard, actual camera, saved enrollment, or system locking is involved.
    scene.update(faces=[], key=True)
    for _ in range(10):
        yield
    assert scene["locks"] == count and not scene["keyboard"]
    settings = dict(fl.load_config(), lock_on_unverified_input=True, lock_on_camera_loss=False,
                    lock_on_clear_face=False, lock_on_unverified_face=False, check_interval_sec=5)
    fl.save_config(settings)
    for _ in range(28):
        yield
    assert scene["keyboard"] and scene["locks"] == count, "no input must not trigger the rule"
    scene.update(faces=[ME, sim_face(160)], key=True)
    for _ in range(28):
        yield
    assert scene["locks"] == count, "every visible person was allowed"

    turned = ME.copy()
    turned[8] += 16  # moderate yaw, out of the original front-facing range
    scene.update(faces=[turned], key=True)
    for _ in range(28):
        yield
    assert scene["locks"] == count, "a strong new angled match must verify typing"
    turned_unknown = STRANGER.copy()
    turned_unknown[8] -= 16
    distant = STRANGER.copy()
    distant[2] = 30
    for feed, faces in [("stalled", [ME]), ("working", []), ("black", []), ("missing", []),
                        ("working", [ME, STRANGER]), ("working", [ME, distant]),
                        ("working", [turned, turned_unknown]),
                        ("working", [ME, unclear_face]), ("working", [STRANGER])]:
        scene.update(feed=feed, faces=faces, key=True)
        start = clock["t"]
        while not scene["locked"]:
            assert clock["t"] - start < 1.5, (feed, "typing must trigger a prompt lock")
            yield
            if feed == "missing":
                scene["key"] = True  # continued typing cannot extend the window
        event = fl.list_events()[0]
        assert event["kind"] == "keyboard" and not event["has_photo"] and not event["can_teach"]
        assert not fl.is_false_lock(dict(event, signin_after=1))
        assert refused(fl.cmd_label, cfg, ns(target=event["id"], stranger=True, person=None))
        for _ in range(2):
            yield
        assert not scene["keyboard"] and scene["active_camera"] is None
        scene.update(locked=False, feed="working", faces=[ME], key=False)
        for _ in range(3):
            yield
        assert fl.read_json(fl.STATE_FILE, {})["state"] == "watching"
    assert scene["notified"] == 4, "disabling the override must prevent automatic pauses"
    count = scene["locks"]
    scene.update(faces=[], key=True)
    yield
    fl.set_paused(True, "test")
    for _ in range(4):
        yield
    assert not scene["keyboard"] and scene["locks"] == count
    fl.set_paused(False, "test")
    for _ in range(26):
        yield
    assert scene["locks"] == count
    scene["key"] = True
    yield
    fl.save_config(dict(settings, lock_on_unverified_input=False))
    for _ in range(12):
        yield
    assert not scene["keyboard"] and scene["locks"] == count
    print("keyboard rule ok")

    # Replay slow starts without accessing the physical camera or locking Windows.
    fl.save_config(dict(settings, lock_on_camera_loss=True, camera_loss_sec=3))
    def reopen(feed):
        scene.update(locked=True, key=False)
        yield
        assert scene["active_camera"] is None and scene["standby"] == 1
        scene.update(locked=False, feed=feed, faces=[ME])
        started = clock["t"]
        yield
        return started

    started = yield from reopen("starting")
    while clock["t"] - started < 3.5:
        yield
    assert not scene["locked"], "a slow camera must get time to return its first frame"
    scene["feed"] = "working"
    yield
    assert scene["keyboard"] and scene["locks"] == count
    scene["feed"] = "stalled"
    stalled = clock["t"]
    while not scene["locked"]:
        assert clock["t"] - stalled < 3.2, "a frozen frame must not get startup time"
        yield
    assert clock["t"] - stalled >= 2.9
    for mode, seconds in [("starting", 8), ("black", 3), ("missing", 3)]:
        started = yield from reopen(mode)
        while not scene["locked"]:
            assert clock["t"] - started < seconds + 0.2, mode
            yield
        assert clock["t"] - started >= seconds and fl.list_events()[0]["kind"] == "camera"
        assert fl.list_events()[0]["reason"] == {"starting": "startup", "black": "dark", "missing": "offline"}[mode]

    # A single tap during a slow post-unlock open must be checked on the first frame.
    started = yield from reopen("starting")
    scene["key"] = True
    while clock["t"] - started < 6.5:
        assert not scene["locked"]
        yield
    scene.update(feed="working", faces=[ME])
    yield
    scene.update(feed="stalled", faces=[])
    for _ in range(24):
        yield
    assert not scene["locked"], "the first fresh allowed frame should verify the pending tap"
    scene.update(feed="working", faces=[], key=True)
    typed = clock["t"]
    while not scene["locked"]:
        assert clock["t"] - typed < 1.3, "the exception must end on the first frame"
        yield
    assert fl.list_events()[0]["reason"] == "no_face"

    # No other rule should be needed to enforce a pending key. A second face
    # or unverified posture must still fail, including during passive grace.
    fl.save_config(settings)
    for mode, faces, reason in [("working", [ME, STRANGER], "mismatch"),
                                ("working", [unclear_face], "unclear"),
                                ("black", [], "dark"), ("missing", [], "offline")]:
        started = yield from reopen("starting")
        scene["key"] = True
        while clock["t"] - started < 2:
            assert not scene["locked"]
            yield
        arrived = clock["t"]
        scene.update(feed=mode, faces=faces)
        while not scene["locked"]:
            assert clock["t"] - arrived < 1.3
            yield
        assert fl.list_events()[0]["reason"] == reason, fl.list_events()[0]

    started = yield from reopen("starting")
    while not scene["locked"]:
        assert clock["t"] - started < 8.3, "repeated typing must not restart the eight-second limit"
        scene["key"] = True
        yield
    assert clock["t"] - started >= 8
    assert fl.list_events()[0]["kind"] == "keyboard" and fl.list_events()[0]["reason"] == "startup"

    # Unlocking while manually paused must not give a later resume eight seconds.
    fl.set_paused(True, "test")
    scene.update(locked=False, feed="starting")
    yield
    assert not scene["keyboard"] and scene["active_camera"] is None and scene["standby"] is None
    fl.set_paused(False, "test")
    scene["key"] = True
    typed = clock["t"]
    while not scene["locked"]:
        assert clock["t"] - typed < 1.3, "manual resume requires strict verification"
        yield
    assert fl.list_events()[0]["kind"] == "keyboard"
    print("camera startup, pending unlock typing, strict checks and manual pause ok")
    raise Stop()


script = monitor_script()
try:
    fl.cmd_run(fl.load_config(), ns(camera=0))
    raise AssertionError("the monitor exited (is another self-check running?)")
except Stop as stop:
    assert not stop.args, stop.args
assert fl.Stats().hours, "match scores of the person in view are recorded"
print("ok")
