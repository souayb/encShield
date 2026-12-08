"""Self-check: python test_facelock.py   (no camera, no models; data goes to a temporary folder)"""
import os
import tempfile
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
assert not fl.usable_frame(None) and not fl.usable_frame(np.zeros((48, 64, 3), np.uint8))
assert fl.usable_frame(np.full((48, 64, 3), 50, np.uint8))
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

    best_score = staticmethod(fl.FaceEngine.best_score)


class SimCamera:
    def release(self):
        pass


class SimFeed:
    def __init__(self):
        self.request(None)

    def request(self, camera):
        scene["active_camera"] = camera
        if camera is not None:
            scene["cameras"].append(camera)
        self.frame, self.last_usable = None, None

    def snapshot(self):
        if scene["active_camera"] is None or scene["feed"] == "stalled":
            return self.frame, self.last_usable
        if scene["feed"] == "missing":
            return None, self.last_usable
        self.frame = np.full((48, 64, 3), 100 if scene["feed"] == "working" else 0, np.uint8)
        if fl.usable_frame(self.frame):
            self.last_usable = clock["t"]
        return self.frame, self.last_usable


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
fl.is_session_locked = lambda: scene["locked"]
fl.monitor_running = lambda: False
fl.start_hotkey_listener = lambda: None
fl.notify = lambda text: scene.update(notified=scene["notified"] + 1)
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
    for _ in range(40):
        yield
    trusted = fl.read_json(fl.STATE_FILE, {})
    assert trusted["state"] == "trusted" and scene["notified"] == 1 and scene["locks"] == 2
    assert scene["active_camera"] == 1, "camera stays open during the face-check pause"
    assert 589 < trusted["until"] - clock["t"] < 600

    # A brief camera interruption is tolerated, then a stalled driver overrides trust.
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
    assert abs(fl.read_json(fl.STATE_FILE, {})["until"] - trusted["until"]) < 0.1
    assert scene["locks"] == 3 and scene["notified"] == 1

    # Camera-only locks do not renew trust. Manual pause releases the camera.
    scene["feed"] = "black"
    while scene["locks"] < 4:
        assert clock["t"] < trusted["until"]
        yield
    for _ in range(2):
        yield
    scene["locked"] = False
    fl.set_paused(True, "test")
    for _ in range(10):
        yield
    assert scene["active_camera"] is None and scene["locks"] == 4 and scene["notified"] == 1
    fl.set_paused(False, "test")
    scene.update(faces=[ME], feed="working")
    clock["t"] = trusted["until"] + 1
    for _ in range(5):
        yield
    assert fl.read_json(fl.STATE_FILE, {})["state"] == "watching"
    raise Stop()


script = monitor_script()
try:
    fl.cmd_run(fl.load_config(), ns(camera=0))
    raise AssertionError("the monitor exited (is another self-check running?)")
except Stop as stop:
    assert not stop.args, stop.args
assert fl.Stats().hours, "match scores of the person in view are recorded"
print("ok")
