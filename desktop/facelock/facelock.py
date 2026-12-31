"""FaceLock - lock the computer (Windows or macOS) when the webcam sees a face that is not an allowed person.

Commands:
  python facelock.py cameras                      list working camera indexes
  python facelock.py enroll [--person NAME] [--add] [--camera N]
                                                  capture a person's face (default person: Owner);
                                                  --add keeps their existing samples
  python facelock.py enroll --angles --person NAME [--add]
                                                  compare head angles while paused, --add saves training vectors
  python facelock.py test   [--camera N]          live preview with match scores, nothing gets locked
  python facelock.py run    [--camera N]          background monitor (pythonw.exe on Windows, the LaunchAgent on macOS)
  python facelock.py pause | resume               temporarily disable / re-enable locking

Commands used by the EncShield app (each prints one JSON object):
  status | events | evaluate                      state, recent locks, per-model quality
  photo ID                                        a lock's face photo as base64 JPEG
  label ID --person NAME | --stranger             review a lock, learn from clear faces only
  person-remove NAME | person-rename OLD NEW
  model-add PATH --name NAME | model-use NAME | model-remove NAME
  set KEY VALUE                                   threshold, keep_lock_photos, photo_days, strikes_to_lock, camera
  save-rules JSON                                 save the detection rules together
  train | apply-training TOKEN | reset-training    compare, enable or remove local metric training
  restart                                         restart the login task's monitor

Everything stays local, under the folder holding this file (or FACELOCK_HOME):
  models/     detector + recognition models (.onnx)
  people/     one folder per allowed person: face crops and their embeddings per model
  events/     one record per lock; the face photo is deleted after photo_days
  strangers/  embeddings (numbers only) of faces you labelled as strangers
"""
import argparse
import base64
import ctypes
import hashlib
import json
import logging
import multiprocessing
import os
import re
import shutil
import sys
import tempfile
import threading
import time

import cv2
import numpy as np
import metric_training as metric

# Raise with every change the app's page depends on, together with NEEDS_VERSION in src/components/FaceLock.tsx.
VERSION = 11
TRAINING_VERSION = 9  # Keep valid profiles across unrelated monitor updates.
CAMERA_STARTUP_SEC = 8
HERE = os.path.dirname(os.path.abspath(__file__))
# Data folder. Tests point FACELOCK_HOME at a temporary folder.
HOME = os.environ.get("FACELOCK_HOME") or HERE


def P(*parts):
    return os.path.join(HOME, *parts)


DET_MODEL = P("models", "face_detection_yunet_2023mar.onnx")
REC_MODEL = P("models", "face_recognition_sface_2021dec.onnx")
OWNER_FILE = P("owner.npy")  # version 1 stored one person's SFace samples here
CONFIG_FILE = P("config.json")
PAUSE_FILE = P("PAUSED")
LOG_FILE = P("facelock.log")
STATE_FILE = P("state.json")
STATS_FILE = P("stats.json")
TRAINING_FILE = P("training.json")
STAMP_FILE = P("people", ".stamp")  # touched whenever samples change, so the monitor reloads
BUILTIN_MODEL = "sface"
DEFAULT_PERSON = "Owner"

DEFAULTS = {
    "camera": 0,
    # SFace cosine similarity: OpenCV's reference threshold for "same person" is 0.363.
    # A face scoring below this against every enrolled sample counts as a stranger.
    "match_threshold": 0.363,
    # Ignore faces smaller than this many pixels wide (people far away in the office).
    "min_face_width": 90,
    # Consecutive checks with a stranger before locking (2 x 0.3 s = locks in about 1 s).
    "strikes_to_lock": 2,
    "lock_on_clear_face": True,
    "check_interval_sec": 0.3,
    "detector_score": 0.8,
    # The frontal range uses the configured threshold. Moderate angles require
    # stronger evidence and extreme poses remain unverified.
    # Tune with "test", which shows y(aw) and p(itch) for each face.
    "max_yaw": 0.3,
    "pitch_range": [0.35, 0.75],
    # Only a verified match can start or renew a track for the passive face rules.
    "track_timeout_sec": 2,
    # Any OTHER face that cannot be checked (covered, turned) locks after this many checks (~3 s).
    "unclear_strikes_to_lock": 10,
    "lock_on_unverified_face": True,
    # --- Emergency path ---
    # Short pause after you sign back in, so the lock screen fading out is not misread.
    "unlock_grace_sec": 3,
    # Repeated confirmed unlocks after FaceLock locks can pause every automatic rule.
    "trust_enabled": True,
    "trust_after_signins": 2,
    "trust_window_min": 10,
    "trust_minutes": 10,
    # Require usable video while watching an unlocked session.
    "lock_on_camera_loss": False,
    "camera_loss_sec": 5,
    # Opt in to verifying the person at the keyboard on Windows.
    "lock_on_unverified_input": False,
    # --- Models ---
    # The recognition model in use: "sface" (built in) or a name registered with model-add.
    "model": BUILTIN_MODEL,
    # Your own models: {name: {"path": ..., "threshold": ..., "dim": ...}}. Any ONNX face-embedding
    # model taking a 112x112 aligned RGB crop scaled to [-1, 1] (ArcFace, AdaFace, ...).
    "models": {},
    # --- Reviewing locks ---
    # Keep a small photo of the face that triggered each lock, so you can say who it was.
    # It may show other people: it is deleted after photo_days and never leaves this PC.
    "keep_lock_photos": True,
    "photo_days": 7,
}

RULE_LIMITS = {
    "threshold": ("Match cutoff", 0.05, 0.95, (int, float)),
    "min_face_width": ("Minimum face width", 1, 1920, (int,)),
    "check_interval_sec": ("Check interval", 0.1, 5, (int, float)),
    "strikes_to_lock": ("Clear face checks", 1, 60, (int,)),
    "unclear_strikes_to_lock": ("Unverified face checks", 1, 60, (int,)),
    "trust_after_signins": ("Successful unlocks", 2, 10, (int,)),
    "trust_window_min": ("Unlock window", 1, 60, (int,)),
    "trust_minutes": ("FaceLock pause", 1, 60, (int,)),
    "camera_loss_sec": ("Camera timeout", 3, 30, (int,)),
}
TRUST_KEYS = ("trust_enabled", "trust_after_signins", "trust_window_min", "trust_minutes")
RULE_SWITCHES = ("lock_on_clear_face", "lock_on_unverified_face", "trust_enabled", "lock_on_camera_loss",
                 "lock_on_unverified_input")
RULE_KEYS = (*RULE_LIMITS, *RULE_SWITCHES)
FACE_EVENTS = ("clear", "unclear")


def load_config():
    cfg = dict(DEFAULTS)
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, encoding="utf-8") as f:
            cfg.update(json.load(f))
    else:
        save_config(DEFAULTS)
    return cfg


def save_config(cfg):
    os.makedirs(HOME, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=HOME, delete=False) as f:
            temporary = f.name
            json.dump(cfg, f, indent=2)
        os.replace(temporary, CONFIG_FILE)
    finally:
        if temporary and os.path.exists(temporary):
            os.remove(temporary)


def model_specs(cfg):
    """Every usable recognition model: the built-in SFace plus the user's own."""
    specs = {BUILTIN_MODEL: {"path": REC_MODEL, "threshold": cfg["match_threshold"], "builtin": True}}
    for name, spec in cfg.get("models", {}).items():
        specs[name] = dict(spec, builtin=False)
    return specs


def active_model(cfg):
    return cfg["model"] if cfg.get("model") in model_specs(cfg) else BUILTIN_MODEL


def runtime_config(cfg):
    """The config the matching code sees: match_threshold is the active model's threshold."""
    return dict(cfg, match_threshold=model_specs(cfg)[active_model(cfg)]["threshold"])


def detection_rules(cfg, threshold):
    """The rule settings with the active model's own match cutoff."""
    return {key: threshold if key == "threshold" else cfg[key] for key in RULE_KEYS}


def set_threshold(cfg, model, value):
    if model == BUILTIN_MODEL:
        cfg["match_threshold"] = value
    else:
        cfg["models"][model]["threshold"] = value


# ---------- Platform helpers ----------
# Windows uses user32/kernel32; macOS uses the login framework, CoreGraphics and a lock file.
# Each helper keeps the same name and meaning on both, so the monitor loop is shared.
IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
MUTEX_NAME = "Local\\FaceLockMonitor"
LOCK_FILE = P("monitor.lock")  # macOS single-instance lock (flock), released when the process exits
LAUNCH_LABEL = "com.desktopanalyser.facelock"  # macOS LaunchAgent written by install.sh

if IS_WINDOWS:
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    wtsapi = ctypes.windll.wtsapi32
    wtsapi.WTSQuerySessionInformationW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
    ]
    wtsapi.WTSQuerySessionInformationW.restype = wintypes.BOOL
    wtsapi.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    wtsapi.WTSFreeMemory.restype = None

    class SessionInfoPrefix(ctypes.Structure):
        _fields_ = [("session_id", wintypes.ULONG), ("state", ctypes.c_int), ("flags", wintypes.LONG)]

    class SessionInfoData(ctypes.Union):
        # WTSINFOEX_LEVEL1 also contains LARGE_INTEGER timestamps with 8-byte alignment.
        _fields_ = [("level1", SessionInfoPrefix), ("alignment", ctypes.c_longlong)]

    class SessionInfoEx(ctypes.Structure):
        _fields_ = [("level", wintypes.DWORD), ("data", SessionInfoData)]

    class InputDevice(ctypes.Structure):
        _fields_ = [("page", wintypes.USHORT), ("usage", wintypes.USHORT),
                    ("flags", wintypes.DWORD), ("target", wintypes.HWND)]

    user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                     ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                     wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.RegisterRawInputDevices.argtypes = [ctypes.POINTER(InputDevice), wintypes.UINT, wintypes.UINT]
    user32.RegisterRawInputDevices.restype = wintypes.BOOL
    user32.PeekMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT]
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.DestroyWindow.argtypes = [wintypes.HWND]


class KeyboardActivity:
    """A presence signal only. Never fetch the input payload, key codes or text."""
    def __init__(self):
        self.window = None

    def enable(self, enabled):
        if not enabled:
            if self.window:
                remove = InputDevice(1, 6, 1, None)  # RIDEV_REMOVE
                user32.RegisterRawInputDevices(ctypes.byref(remove), 1, ctypes.sizeof(remove))
                user32.DestroyWindow(self.window)
                self.window = None
            return False
        if not IS_WINDOWS:
            return False
        if not self.window:
            # Use a message-only window on the monitor thread. Register the keyboard
            # usage alone. Mouse motion must not trigger the typing rule.
            window = user32.CreateWindowExW(0, "STATIC", "", 0, 0, 0, 0, 0, -3, None, None, None)
            if not window:
                return False
            keyboard = InputDevice(1, 6, 0x100, window)  # RIDEV_INPUTSINK
            if not user32.RegisterRawInputDevices(ctypes.byref(keyboard), 1, ctypes.sizeof(keyboard)):
                user32.DestroyWindow(window)
                return False
            self.window = window
        return True

    def activity(self):
        if not self.window:
            return False
        msg = wintypes.MSG()
        active = False
        while user32.PeekMessageW(ctypes.byref(msg), self.window, 0xFF, 0xFF, 1):  # WM_INPUT, PM_REMOVE
            if msg.message == 0xFF:
                active = True
                user32.DefWindowProcW(msg.hWnd, msg.message, msg.wParam, msg.lParam)
        return active


class TypingCheck:
    """Require a new verified frame after activity. Repeated input never extends a deadline."""
    TIMEOUT = 1.0

    def __init__(self):
        self.since = None

    def start(self, tick, startup_until=None):
        if self.since is None:
            self.since = tick
            self.waiting = startup_until is not None
            self.deadline = startup_until if self.waiting else tick + self.TIMEOUT
            self.reason = "no_fresh_frame"

    def video_ready(self, tick):
        # Keep the original key time so the first frame itself can verify it.
        if self.since is not None and self.waiting:
            self.waiting = False
            if tick < self.deadline:
                self.deadline = tick + self.TIMEOUT

    def expired(self, tick):
        return self.since is not None and tick >= self.deadline

    def verify(self, captured, scores, cfg):
        if self.since is None or captured is None or captured <= self.since:
            return
        if not scores:
            self.reason = "no_face"
        elif any(s is None for s in scores):
            self.reason = "unclear"
        elif not all(s >= cfg["match_threshold"] for s in scores):
            self.reason = "mismatch"
        else:
            self.since = None


def lock_workstation():
    if IS_WINDOWS:
        return bool(user32.LockWorkStation())
    if IS_MAC:
        try:
            # The same call as Control-Command-Q; works for a normal user, no permissions needed.
            login = ctypes.CDLL("/System/Library/PrivateFrameworks/login.framework/Versions/Current/login")
            if login.SACLockScreenImmediate() == 0:
                return True
        except (OSError, AttributeError):
            pass
        # Fallback: sleep the display; locks when "Require password immediately" is set.
        import subprocess
        return subprocess.run(["/usr/bin/pmset", "displaysleepnow"], capture_output=True).returncode == 0
    return False


def notify(text):
    """Non-blocking message to the user (works with no console)."""
    import threading
    if IS_WINDOWS:
        flags = 0x40 | 0x40000 | 0x10000  # MB_ICONINFORMATION | MB_TOPMOST | MB_SETFOREGROUND
        threading.Thread(target=user32.MessageBoxW, args=(0, text, "FaceLock", flags), daemon=True).start()
    elif IS_MAC:
        import subprocess
        # Passed as argv, never interpolated into the AppleScript source.
        script = "on run argv\ndisplay notification (item 1 of argv) with title \"FaceLock\"\nend run"
        threading.Thread(target=subprocess.run, args=(["/usr/bin/osascript", "-e", script, text],),
                         kwargs={"capture_output": True}, daemon=True).start()


def is_paused():
    return os.path.exists(PAUSE_FILE)


def set_paused(paused, reason):
    if paused:
        open(PAUSE_FILE, "w").close()
    elif os.path.exists(PAUSE_FILE):
        os.remove(PAUSE_FILE)
    logging.info("%s (%s)", "PAUSED" if paused else "RESUMED", reason)


_instance_lock = None  # keeps the macOS lock file open for the life of `run`


def acquire_single_instance():
    """True if this process is now the only monitor; False if one is already running."""
    global _instance_lock
    if IS_WINDOWS:
        _instance_lock = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        return kernel32.GetLastError() != 183  # ERROR_ALREADY_EXISTS
    import fcntl
    f = open(LOCK_FILE, "a+")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return False
    _instance_lock = f
    return True


def monitor_running():
    """True while a `run` monitor holds its single-instance mutex / lock file."""
    if IS_WINDOWS:
        handle = kernel32.OpenMutexW(0x00100000, False, MUTEX_NAME)  # SYNCHRONIZE
        if not handle:
            return False
        kernel32.CloseHandle(handle)
        return True
    if _instance_lock is not None:
        return True
    if not os.path.exists(LOCK_FILE):
        return False
    import fcntl
    with open(LOCK_FILE, "a+") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(f, fcntl.LOCK_UN)
        return False


def start_hotkey_listener():
    """Ctrl+Alt+Shift+P toggles pause from anywhere (Windows). On macOS a global hotkey needs
    Accessibility permission, so pausing goes through the app, `facelock.py pause` or the
    emergency-stop file instead."""
    if not IS_WINDOWS:
        logging.info("Pause hotkey not available on this system: use the app, 'pause', or emergency-stop")
        return
    import threading
    from ctypes import wintypes

    def loop():
        mods = 0x0001 | 0x0002 | 0x0004 | 0x4000  # ALT | CTRL | SHIFT | NOREPEAT
        if not user32.RegisterHotKey(None, 1, mods, ord("P")):
            logging.warning("Could not register Ctrl+Alt+Shift+P (used by another app)")
            return
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == 0x0312:  # WM_HOTKEY
                now_paused = not is_paused()
                set_paused(now_paused, "hotkey")
                notify("FaceLock PAUSED - it will not lock until you press Ctrl+Alt+Shift+P again."
                       if now_paused else "FaceLock RESUMED - watching again.")

    threading.Thread(target=loop, daemon=True).start()


def _mac_screen_locked():
    """CGSessionCopyCurrentDictionary()["CGSSessionScreenIsLocked"], read through ctypes."""
    cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    cg.CGSessionCopyCurrentDictionary.restype = ctypes.c_void_p
    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
    cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFDictionaryGetValue.restype = ctypes.c_void_p
    cf.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    cf.CFBooleanGetValue.restype = ctypes.c_bool
    cf.CFBooleanGetValue.argtypes = [ctypes.c_void_p]
    cf.CFRelease.argtypes = [ctypes.c_void_p]
    session = cg.CGSessionCopyCurrentDictionary()
    if not session:
        return True  # no GUI session for this user (logged out / fast user switched away)
    key = cf.CFStringCreateWithCString(None, b"CGSSessionScreenIsLocked", 0x08000100)  # UTF-8
    try:
        value = cf.CFDictionaryGetValue(session, key)
        return bool(value) and cf.CFBooleanGetValue(value)
    finally:
        cf.CFRelease(key)
        cf.CFRelease(session)


def is_session_locked():
    """True while locked, False while unlocked, or None without a confirmed active session."""
    if IS_MAC:
        try:
            return _mac_screen_locked()
        except OSError:
            return None
    if not IS_WINDOWS:
        return False
    data = ctypes.c_void_p()
    size = wintypes.DWORD()
    # WTS_CURRENT_SESSION, WTSSessionInfoEx. Reading this state does not switch desktops.
    if not wtsapi.WTSQuerySessionInformationW(None, 0xFFFFFFFF, 25, ctypes.byref(data), ctypes.byref(size)):
        return None
    try:
        if size.value < ctypes.sizeof(SessionInfoEx):
            return None
        info = ctypes.cast(data, ctypes.POINTER(SessionInfoEx)).contents
        if info.level != 1 or info.data.level1.state != 0:  # WTSActive
            return None
        flags = info.data.level1.flags
        return flags == 0 if flags in (0, 1) else None
    finally:
        wtsapi.WTSFreeMemory(data)


# ---------- Face processing ----------
def load_embedder(path):
    """An ONNX face-embedding network (112x112 aligned crop in, feature vector out)."""
    return cv2.dnn.readNetFromONNX(path)


class FaceEngine:
    def __init__(self, cfg, models=None):
        """`models`: recognition models to load; by default only the active one (a big model costs RAM)."""
        self.cfg = cfg
        self.det = cv2.FaceDetectorYN.create(DET_MODEL, "", (320, 320), cfg["detector_score"], 0.3, 5000)
        # SFace is always loaded: its alignCrop does the 5-point face alignment for every model.
        self.rec = cv2.FaceRecognizerSF.create(REC_MODEL, "")
        self.model = active_model(cfg)
        specs = model_specs(cfg)
        self.nets = {m: load_embedder(specs[m]["path"]) for m in (models or [self.model]) if m != BUILTIN_MODEL}

    def faces(self, frame):
        h, w = frame.shape[:2]
        self.det.setInputSize((w, h))
        _, faces = self.det.detect(frame)
        return [] if faces is None else list(faces)

    def align(self, frame, face):
        """The 112x112 aligned crop of a detected face."""
        return self.rec.alignCrop(frame, face)

    def embed_crop(self, crop, model=None):
        """Unit-length embedding of an aligned crop with `model` (default: the active one)."""
        model = model or self.model
        if model == BUILTIN_MODEL:
            feat = self.rec.feature(crop)
        else:
            net = self.nets[model]
            net.setInput(cv2.dnn.blobFromImage(crop, 1 / 127.5, (112, 112), (127.5, 127.5, 127.5), swapRB=True))
            feat = net.forward()
        feat = np.asarray(feat, np.float32).ravel()
        return feat / np.linalg.norm(feat)

    def embed(self, frame, face):
        return self.embed_crop(self.align(frame, face))


def pose(face):
    """(yaw, pitch) from YuNet landmarks; about (0, 0.55) when looking straight at the camera."""
    rex, rey, lex, ley, nx, ny, rmx, rmy, lmx, lmy = face[4:14]
    eye_x, eye_y = (rex + lex) / 2, (rey + ley) / 2
    yaw = (nx - eye_x) / max(abs(lex - rex), 1)
    pitch = (ny - eye_y) / max((rmy + lmy) / 2 - eye_y, 1)
    return float(yaw), float(pitch)


def frontal(face, cfg):
    yaw, pitch = pose(face)
    lo, hi = cfg["pitch_range"]
    return abs(yaw) <= cfg["max_yaw"] and lo <= pitch <= hi


def face_view(face, cfg):
    """Keep the original front view. Only score moderate turns with usable landmarks."""
    if frontal(face, cfg):
        return "front"
    yaw, pitch = pose(face)
    # Yaw is measured relative to projected eye spacing, which shrinks as
    # the head turns. Keep absolute landmark floors to reject near profiles.
    if not (np.isfinite(face).all() and face[2] >= 64 and face[3] >= 64
            and face[-1] >= cfg["detector_score"] and abs(yaw) <= 1.05 and 0.10 <= pitch <= 0.98):
        return None
    _, _, w, h, rex, rey, lex, ley, _, _, _, rmy, _, lmy, _ = face
    if abs(lex - rex) < max(10, w * 0.12) or (rmy + lmy - rey - ley) / 2 < max(10, h * 0.12):
        return None
    if abs(yaw) > cfg["max_yaw"]:
        return "side_a" if yaw < 0 else "side_b"
    return "up" if pitch < cfg["pitch_range"][0] else "down"


def angle_cutoff(cfg):
    return max(0.55, cfg["match_threshold"])


def view_score(score, view, cfg):
    # A weak score at an angle is inconclusive. Never turn it into a clear
    # stranger sample or let a previous match satisfy a fresh typing check.
    if np.isfinite(score) and (view == "front" or (view is not None and score >= angle_cutoff(cfg))):
        return score
    return None


def iou(a, b):
    """Overlap of two face boxes, 0..1."""
    ax, ay, aw, ah = a[:4]
    bx, by, bw, bh = b[:4]
    inter = max(0, min(ax + aw, bx + bw) - max(ax, bx)) * max(0, min(ay + ah, by + bh) - max(ay, by))
    return float(inter / (aw * ah + bw * bh - inter))


def look(eng, owner, frame, cfg, include_distant=False):
    """Best allowed-person score for each relevant face. None means unverified."""
    faces = [f for f in eng.faces(frame) if include_distant or f[2] >= cfg["min_face_width"]]
    scores = []
    for face in faces:
        view = face_view(face, cfg)
        scores.append(view_score(owner.score(eng.embed(frame, face)), view, cfg) if view else None)
    return faces, scores


def pick_owner(faces, scores, track, cfg):
    """Index of the allowed person's face: the best clear match, else the face continuing their track."""
    matches = [i for i, s in enumerate(scores) if s is not None and s >= cfg["match_threshold"]]
    if matches:
        return max(matches, key=lambda i: scores[i])
    if track is None or not faces:
        return None
    best = max(range(len(faces)), key=lambda i: iou(faces[i], track))
    return best if scores[best] is None and iou(faces[best], track) >= 0.3 else None


def newcomers(scores, me, cfg):
    """Scores of faces that are not an allowed person: a number = clearly someone else, None = unclear."""
    return [s for i, s in enumerate(scores) if i != me and (s is None or s < cfg["match_threshold"])]


def offender(scores, me, cfg):
    """Index of the face that causes a lock: the lowest-scoring clear stranger, else the first unclear face."""
    others = [i for i, s in enumerate(scores) if i != me and (s is None or s < cfg["match_threshold"])]
    clear = [i for i in others if scores[i] is not None]
    if clear:
        return min(clear, key=lambda i: scores[i])
    return others[0] if others else None


def open_camera(index, attempts=3, *, warmup=True):
    """Opens a camera, retrying briefly: a camera that's waking up (or was just released by
    another app) can fail the first open on macOS, then work a second later."""
    backend = cv2.CAP_DSHOW if IS_WINDOWS else cv2.CAP_AVFOUNDATION if IS_MAC else cv2.CAP_ANY
    cap = None
    for attempt in range(attempts):
        cap = cv2.VideoCapture(index, backend)
        if cap.isOpened():
            break
        cap.release()
        cap = None
        if attempt + 1 < attempts:
            time.sleep(1)
    if cap is None:
        return None
    # Some DirectShow drivers reopen the device even for a no-op format change.
    for prop, size in ((cv2.CAP_PROP_FRAME_WIDTH, 640), (cv2.CAP_PROP_FRAME_HEIGHT, 480)):
        if not IS_WINDOWS or cap.get(prop) != size:
            cap.set(prop, size)
    if warmup:  # Enrollment and previews can discard frames while auto-exposure settles.
        for _ in range(5):
            cap.read()
    return cap


def camera_error(index, kind="open"):
    """What to tell the user when a camera can't be used. On macOS the usual cause is the camera
    permission of the app that started FaceLock, which macOS denies silently."""
    problem = f"Can't open camera {index}." if kind == "open" else f"Camera {index} gives no picture."
    if IS_MAC:
        return (f"{problem} macOS may not have allowed the app that started FaceLock to use the camera: turn it on in "
                "System Settings > Privacy & Security > Camera (EncShield, or for the browser preview the terminal or "
                "editor running it), then try again. Another app may also be using the camera, or pick another camera in Settings.")
    if kind == "open":
        return f"{problem} Check that no other app is using it, or pick another camera in Settings."
    return f"{problem} Another app may be using it, or pick another camera in Settings."


def grab(cap):
    ok, frame = cap.read()
    return frame if ok and frame is not None else None


def usable_frame(frame):
    """Reject missing, dark and near-uniform images, including bright shutter covers."""
    if frame is None or not frame.size:
        return False
    sample = frame[::8, ::8]
    if sample.ndim == 3:
        sample = cv2.cvtColor(sample, cv2.COLOR_BGR2GRAY)
    dark, bright = np.percentile(sample, (5, 95))
    return bool(bright > 8 and bright - dark >= 6)


def _camera_worker(pipe, camera, opener):
    """Keep blocking native calls outside the Windows monitor. One frame per request."""
    def exit_with_monitor():
        multiprocessing.parent_process().join()
        os._exit(0)  # The scheduled task may have been stopped during a driver call.

    threading.Thread(target=exit_with_monitor, daemon=True).start()
    cap = None
    try:
        while pipe.recv_bytes() == b"read":
            if cap is None:
                pipe.send(None)  # Imports have finished. The driver call starts now.
                cap = opener(camera, attempts=1, warmup=False)
            frame = grab(cap) if cap is not None else None
            pipe.send((time.monotonic(), frame))
            if frame is None:
                return
    except (EOFError, OSError):
        pass  # The monitor released this camera.
    finally:
        pipe.close()
        if cap is not None:
            cap.release()


class WindowsCapture:
    """A stalled open/read/release can be cancelled even if OpenCV never returns."""
    LAUNCH_SEC = 30  # Worker hang detection only. The monitor independently enforces 8 s.
    FIRST_READ_SEC = 4.5  # Leave room to reopen the same device within 8 seconds.
    READ_SEC = 1.5

    def __init__(self, camera, opener):
        ctx = multiprocessing.get_context("spawn")
        self.pipe, child = ctx.Pipe()
        self.process = ctx.Process(target=_camera_worker, args=(child, camera, opener), daemon=True)
        try:
            self.process.start()
        finally:
            child.close()
        self.first = True

    def read_frame(self, cancelled):
        # A slow interpreter launch must not consume the driver retry budget.
        # The monitor still enforces the original start and loss deadlines.
        deadline = time.monotonic() + (self.LAUNCH_SEC if self.first else self.READ_SEC)
        self.pipe.send_bytes(b"read")
        while not cancelled():
            if self.pipe.poll(0.05):
                response = self.pipe.recv()
                if response is not None:
                    return response
                self.first = False
                deadline = min(deadline, time.monotonic() + self.FIRST_READ_SEC)
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError("camera driver did not respond")
        return None, None

    def release(self):
        self.pipe.close()
        self.process.join(0.15)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(0.25)
        if not self.process.is_alive():
            self.process.close()


class CameraFeed:
    """The monitor keeps checking for camera loss while a driver call is blocked."""
    def __init__(self, *, isolated=IS_WINDOWS, opener=None):
        self._isolated = isolated
        self._open = opener or open_camera
        self._changed = threading.Condition()
        self._camera = self._standby = None
        self._generation = 0
        self._frame = self._previous = None
        self._last_usable = None
        self._status = "off"
        threading.Thread(target=self._capture, name="FaceLock camera", daemon=True).start()

    def request(self, camera, *, standby=None):
        # Preload Python and OpenCV while locked. The worker cannot open the
        # device until the monitor asks for a frame after Windows unlocks.
        if not self._isolated or camera is not None:
            standby = None
        with self._changed:
            if (self._camera, self._standby) != (camera, standby):
                self._camera, self._standby = camera, standby
                self._generation += 1
                self._frame = self._previous = self._last_usable = None
                self._status = "starting" if camera is not None else "off"
                self._changed.notify()

    def snapshot(self):
        with self._changed:
            return self._frame, self._last_usable, self._status

    def _capture(self):
        while True:
            with self._changed:
                self._changed.wait_for(lambda: self._camera is not None or self._standby is not None)
                camera = self._camera if self._camera is not None else self._standby
                generation = self._generation
            cap = None
            stalled = False
            try:
                # The very first frame, even a black one, ends the startup allowance.
                cap = (WindowsCapture(camera, self._open) if self._isolated
                       else self._open(camera, attempts=1, warmup=False))
                with self._changed:
                    self._changed.wait_for(lambda: self._standby != camera)
                    if self._camera != camera:
                        continue
                    generation = self._generation
                while cap is not None:
                    with self._changed:
                        if self._generation != generation:
                            break
                    if self._isolated:
                        captured, frame = cap.read_frame(lambda: self._generation != generation)
                    else:
                        frame = grab(cap)
                        captured = time.monotonic()
                    if frame is None:
                        break
                    available = usable_frame(frame)
                    with self._changed:
                        if self._generation != generation:
                            break
                        # Some drivers return the last valid image indefinitely.
                        # A duplicate frame cannot refresh either verification timer.
                        if not available:
                            self._status = "dark or uniform"
                            self._frame = None
                        elif not np.array_equal(frame, self._previous):
                            self._status = "live"
                            # Reopening a stalled driver can return the same cached image.
                            self._frame = self._previous = frame
                            self._last_usable = captured
                        else:
                            self._status = "repeated frame"
                        self._changed.wait_for(lambda: self._generation != generation, timeout=0.1)
            except TimeoutError:
                stalled = True
                logging.warning("Camera %s did not respond, retrying the same device", camera)
            except Exception:
                logging.exception("Camera capture failed")
            finally:
                # Reopening after an error must never restart the startup timer.
                with self._changed:
                    if (self._generation == generation and self._camera is not None
                            and not (stalled and self._status == "starting")):
                        self._status = "open or read failed"
                        self._frame = None
                if cap is not None:
                    try:
                        cap.release()
                    except Exception:
                        logging.exception("Camera could not be released")
            with self._changed:
                self._changed.wait_for(lambda: self._generation != generation, timeout=0.05 if stalled else 0.5)


# ---------- Allowed people ----------
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$")


def check_name(name):
    """A person or model name that is safe as a folder/file name."""
    name = (name or "").strip()
    if not NAME_RE.match(name) or name.endswith((".", " ")):
        fail("Names can use letters, digits, spaces, '-', '_' and '.', up to 40 characters.")
    return name


def touch_samples():
    os.makedirs(P("people"), exist_ok=True)
    with open(STAMP_FILE, "w", encoding="utf-8") as f:
        f.write(str(time.time()))


def migrate_v1():
    """Version 1 kept one person's SFace samples in owner.npy: adopt them once as person "Owner"."""
    marker = P("people", ".migrated")
    if os.path.exists(marker) or not os.path.exists(OWNER_FILE):
        return
    os.makedirs(P("people", DEFAULT_PERSON), exist_ok=True)
    np.save(P("people", DEFAULT_PERSON, BUILTIN_MODEL + ".npy"), np.load(OWNER_FILE))
    open(marker, "w").close()
    touch_samples()


def people():
    root = P("people")
    if not os.path.isdir(root):
        return []
    return sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))


def person_samples(name, model):
    path = P("people", name, model + ".npy")
    return np.load(path) if os.path.exists(path) else np.zeros((0, 0), np.float32)


def person_crops(name):
    folder = P("people", name, "crops")
    return sorted(os.path.join(folder, f) for f in os.listdir(folder) if f.endswith(".jpg")) if os.path.isdir(folder) else []


def allowed_samples(model):
    """All allowed people's embeddings for `model`, one row each, and the person each row belongs to."""
    rows, names = [], []
    for name in people():
        s = person_samples(name, model)
        if len(s):
            rows.append(s)
            names += [name] * len(s)
    return (np.vstack(rows) if rows else np.zeros((0, 0), np.float32)), names


def append_embeddings(name, model, embeddings):
    os.makedirs(P("people", name), exist_ok=True)
    new = np.asarray(embeddings, np.float32).reshape(len(embeddings), -1)
    old = person_samples(name, model)
    np.save(P("people", name, model + ".npy"), np.vstack([old, new]) if len(old) else new)
    touch_samples()


def add_crops(eng, name, crops, models):
    """Keeps aligned face crops for a person and embeds them with every given model.

    The crops are kept so a model added later can be used without everyone enrolling again.
    """
    folder = P("people", name, "crops")
    os.makedirs(folder, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for i, crop in enumerate(crops):
        cv2.imwrite(os.path.join(folder, f"{stamp}-{int(time.time() * 1000) % 1000:03d}-{i:02d}.jpg"), crop)
    for model in models:
        append_embeddings(name, model, [eng.embed_crop(c, model) for c in crops])


def reembed(eng, model):
    """Rebuilds every person's samples for `model` from their kept crops. Returns {person: count}."""
    counts = {}
    for name in people():
        crops = [cv2.imread(p) for p in person_crops(name)]
        crops = [c for c in crops if c is not None]
        if crops:
            np.save(P("people", name, model + ".npy"), np.array([eng.embed_crop(c, model) for c in crops], np.float32))
        counts[name] = len(crops)
    touch_samples()
    return counts


# ---------- Lock events ----------
def event_path(event_id, ext="json"):
    if not re.match(r"^[0-9]{8}-[0-9]{6}-[0-9]{3}$", event_id or ""):
        fail("Unknown lock id.")
    return P("events", f"{event_id}.{ext}")


def record_lock(cfg, kind, score, model, crop=None, embedding=None, now=None, *, reason=None):
    """Stores one lock: numbers always, the face photo only if keep_lock_photos. Returns its id."""
    now = now or time.time()
    os.makedirs(P("events"), exist_ok=True)
    event_id = time.strftime("%Y%m%d-%H%M%S", time.localtime(now)) + f"-{int(now * 1000) % 1000:03d}"
    photo = bool(cfg["keep_lock_photos"] and crop is not None)
    if photo:
        cv2.imwrite(P("events", event_id + ".jpg"), crop)
    event = {
        "id": event_id, "time": now, "kind": kind, "score": None if score is None else round(float(score), 4),
        "model": model, "signin_after": None, "label": None, "reason": reason,
        # Numbers, not a picture: lets a label teach FaceLock even when photos are off.
        "embedding": None if embedding is None else [round(float(x), 5) for x in embedding],
    }
    with open(P("events", event_id + ".json"), "w", encoding="utf-8") as f:
        json.dump(event, f)
    return event_id


def read_event(event_id):
    path = event_path(event_id)
    if not os.path.exists(path):
        fail("That lock is no longer stored.")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def update_event(event_id, **fields):
    event = read_event(event_id)
    event.update(fields)
    with open(event_path(event_id), "w", encoding="utf-8") as f:
        json.dump(event, f)
    return event


def list_events(limit=200):
    folder = P("events")
    if not os.path.isdir(folder):
        return []
    out = []
    for name in sorted((f for f in os.listdir(folder) if f.endswith(".json")), reverse=True)[:limit]:
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                event = json.load(f)
        except (OSError, ValueError):
            continue
        event["has_photo"] = os.path.exists(os.path.join(folder, name[:-5] + ".jpg"))
        embedding = event.pop("embedding", None)
        event["can_teach"] = event.get("kind") == "clear" and bool(embedding or event["has_photo"])
        out.append(event)
    return out


def purge_events(cfg, now=None):
    """Deletes lock photos older than photo_days, and lock records older than 90 days."""
    folder = P("events")
    if not os.path.isdir(folder):
        return
    now = now or time.time()
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        age_days = (now - os.path.getmtime(path)) / 86400
        if (name.endswith(".jpg") and age_days > cfg["photo_days"]) or age_days > 90:
            try:
                os.remove(path)
            except OSError:
                pass


def is_false_lock(event):
    """A lock of an allowed person: labelled as one, or (unlabelled) signed back in within 30 s."""
    if event.get("kind", "clear") not in FACE_EVENTS:
        return False
    if event.get("label"):
        return event["label"] != "stranger"
    return event.get("signin_after") is not None and event["signin_after"] <= 30


# ---------- Live statistics ----------
def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f)
    os.replace(tmp, path)


class Stats:
    """Hourly match-score statistics of the allowed person in view, kept for 7 days."""

    def __init__(self):
        self.hours = read_json(STATS_FILE, {}).get("hours", {})
        self.last_flush = time.time()

    def add(self, score, now=None):
        hour = time.strftime("%Y-%m-%dT%H", time.localtime(now or time.time()))
        h = self.hours.setdefault(hour, {"checks": 0, "sum": 0.0, "min": 1.0})
        h["checks"] += 1
        h["sum"] = round(h["sum"] + score, 4)
        h["min"] = round(min(h["min"], score), 4)

    def flush(self, force=False):
        if not force and time.time() - self.last_flush < 60:
            return
        self.last_flush = time.time()
        keep = sorted(self.hours)[-7 * 24:]
        self.hours = {h: self.hours[h] for h in keep}
        try:
            write_json(STATS_FILE, {"hours": self.hours})
        except OSError:
            pass


def set_state(state, until=None, keyboard=False):
    try:
        write_json(STATE_FILE, {"state": state, "until": until, "time": time.time(),
                                "version": VERSION, "keyboard_active": keyboard})
    except OSError:
        pass


# ---------- Commands ----------
def out(value):
    print(json.dumps(value))


def fail(message):
    print(json.dumps({"ok": False, "error": message}))
    sys.exit(1)


def borrow_camera():
    """Pauses a running monitor so it lets go of the camera. Returns True if resume is needed afterwards."""
    if not monitor_running() or is_paused():
        return False
    open(PAUSE_FILE, "w").close()
    time.sleep(2.5)  # the monitor checks the pause file every second
    return True


def cmd_cameras(cfg, args):
    resume = borrow_camera()
    found = []
    try:
        for i in range(6):
            cap = open_camera(i, attempts=1)  # listing: a missing index shouldn't cost 2 s each
            if cap is None:
                continue
            frame = grab(cap)
            found.append({"index": i, "size": None if frame is None else "%dx%d" % (frame.shape[1], frame.shape[0])})
            cap.release()
    finally:
        if resume and os.path.exists(PAUSE_FILE):
            os.remove(PAUSE_FILE)
    out({"ok": True, "cameras": found, "camera": cfg["camera"]})


def cmd_enroll(cfg, args):
    name = check_name(args.person or DEFAULT_PERSON)
    if getattr(args, "angles", False):
        return guided_angles(runtime_config(cfg), name, args.add)
    specs = model_specs(cfg)
    eng = FaceEngine(cfg, models=list(specs))
    resume = borrow_camera()
    try:
        cap = open_camera(args.camera)
        if cap is None:
            fail(camera_error(args.camera))
        crops, target = [], 25
        print(f"{name}: look at the camera. Slowly turn your head a little left/right/up/down. Press Q to abort.", file=sys.stderr)
        last, last_frame = 0, time.time()
        while len(crops) < target:
            frame = grab(cap)
            if frame is None:
                if time.time() - last_frame > 5:
                    cap.release()
                    fail(camera_error(args.camera, "picture"))
                continue
            last_frame = time.time()
            faces = eng.faces(frame)
            msg = f"{name}  {len(crops)}/{target}"
            if len(faces) == 1 and faces[0][2] >= cfg["min_face_width"] and time.time() - last > 0.25:
                crops.append(eng.align(frame, faces[0]))
                last = time.time()
            elif len(faces) > 1:
                msg += "  - only one person should be in view"
            elif not faces:
                msg += "  - no face found"
            for f in faces:
                x, y, w, h = map(int, f[:4])
                cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 200, 0), 2)
            cv2.putText(frame, msg, (10, 30), cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 255, 255), 2)
            cv2.imshow("FaceLock enroll", frame)
            if cv2.waitKey(1) & 0xFF in (ord("q"), 27):
                cap.release(); cv2.destroyAllWindows()
                fail("Aborted, nothing saved.")
        cap.release(); cv2.destroyAllWindows()
    finally:
        if resume and os.path.exists(PAUSE_FILE):
            os.remove(PAUSE_FILE)
    if not args.add and os.path.isdir(P("people", name)):
        shutil.rmtree(P("people", name))
    add_crops(eng, name, crops, list(specs))
    cfg["camera"] = args.camera
    save_config(cfg)
    out({"ok": True, "person": name, "added": len(crops), "samples": len(person_samples(name, active_model(cfg)))})


def stranger_samples(model):
    path = P("strangers", model + ".npy")
    return np.load(path, allow_pickle=False) if os.path.exists(path) else np.zeros((0, 0), np.float32)


def angle_path(name, model):
    return P("people", name, "angles", model + ".npy")


def angle_samples(name, model, base):
    path = angle_path(name, model)
    if not os.path.isfile(path):
        return base[:0]
    rows = np.load(path, allow_pickle=False)
    if rows.ndim != 2 or rows.shape[1:] != base.shape[1:]:
        raise ValueError("Incompatible angle samples.")
    return rows


def save_angles(cfg, name, rows, token):
    """Add verified positives to the training set only, never to the live gallery."""
    model = active_model(cfg)
    if name not in people() or training_data(load_config())[2] != token:
        fail("Samples or settings changed. Start the guided capture again.")
    if not len(rows):
        return 0
    base = person_samples(name, model)
    new = metric.distinct(rows)
    if not len(base) or new.shape[1] != base.shape[1]:
        fail("Enroll this person before adding angles.")
    if (np.max(new @ base.T, axis=1) < angle_cutoff(cfg)).any():
        fail("An angle could not be verified against this person's original samples.")
    old = angle_samples(name, model, base)
    combined = metric.distinct(np.vstack([old, new])).astype(np.float32)
    added = len(combined) - len(old)
    if added <= 0:
        return 0
    path = angle_path(name, model)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(path), delete=False) as tmp:
        np.save(tmp, combined, allow_pickle=False)
    os.replace(tmp.name, path)
    touch_samples()
    return added


def training_data(cfg):
    """Bind the preview to the model, cutoff, labels and exact local sample data."""
    model = active_model(cfg)
    spec = model_specs(cfg)[model]
    names = people()
    groups = [person_samples(name, model) for name in names]
    negatives = stranger_samples(model)
    path = spec["path"]
    stamp = os.stat(path).st_mtime_ns if os.path.isfile(path) else None
    digest = hashlib.sha256(json.dumps([TRAINING_VERSION, model, spec, stamp, names], sort_keys=True).encode())
    for rows in [*groups, negatives]:
        digest.update(str((rows.shape, rows.dtype)).encode())
        digest.update(rows.tobytes())
    angles = [angle_samples(n, model, g) for n, g in zip(names, groups)]
    for i, rows in enumerate(angles):
        if len(rows):
            digest.update(str(("angles", i, rows.shape, rows.dtype, angle_cutoff(runtime_config(cfg)))).encode())
            digest.update(rows.tobytes())
    return groups, negatives, digest.hexdigest(), angles


def active_weights(cfg, token, dim):
    """Invalid or obsolete profiles must fall back to the original matcher."""
    profile = read_json(TRAINING_FILE, None)
    if not isinstance(profile, dict) or profile.get("token") != token or profile.get("model") != active_model(cfg):
        return None
    try:
        weights = np.asarray(profile["weights"], dtype=np.float32)
    except (ValueError, KeyError, TypeError, OverflowError):
        return None
    if (weights.shape != (dim,) or not np.isfinite(weights).all()
            or weights.min() < np.float32(metric.MIN_WEIGHT) or weights.max() > np.float32(metric.MAX_WEIGHT)):
        return None
    return weights


def training_status(cfg):
    groups, negatives, token, angles = training_data(cfg)
    try:
        smallest = min((len(metric.distinct(group)) for group in groups), default=0)
        count = len(metric.distinct(negatives))
    except ValueError:
        # A bad training sample should not prevent editing the other detection rules.
        smallest = count = 0
    active = bool(smallest and active_weights(cfg, token, groups[0].shape[1]) is not None)
    return {"active": active, "saved": os.path.exists(TRAINING_FILE),
            "min_person": metric.MIN_PERSON, "min_strangers": metric.MIN_STRANGERS,
            "smallest_group": smallest, "strangers": count,
            "angles": sum(map(len, angles)), "angle_cutoff": angle_cutoff(runtime_config(cfg))}


def cmd_train(cfg, args):
    groups, strangers, token, angles = training_data(cfg)
    if args.target != active_model(cfg):
        fail("The active model changed. Refresh FaceLock and try again.")
    if args.command == "apply-training" and args.value != token:
        fail("Samples or settings changed. Train again to compare the new results.")
    try:
        weights, report = metric.compare([metric.distinct(g) for g in groups], metric.distinct(strangers),
                                         runtime_config(cfg)["match_threshold"],
                                         angles=[metric.distinct(a) for a in angles],
                                         angle_cutoff=angle_cutoff(runtime_config(cfg)))
    except ValueError as exc:
        fail(str(exc))
    if args.command == "apply-training":
        if not report["eligible"]:
            fail("This result did not pass the comparison.")
        if training_data(load_config())[2] != token:
            fail("Samples or settings changed. Train again to compare the new results.")
        # Never accept weights supplied by a client or alter the underlying embeddings.
        write_json(TRAINING_FILE, {"model": active_model(cfg), "token": token, "weights": weights.tolist()})
    out({"ok": True, "token": token, **report})


def cmd_reset_training(cfg, args):
    try:
        os.remove(TRAINING_FILE)
    except FileNotFoundError:
        pass
    out({"ok": True})


class Gallery:
    """Apply the same metric to saved templates and live queries, never to stored data."""
    def __init__(self, cfg):
        model = active_model(cfg)
        samples, _ = allowed_samples(model)
        self.weights = None
        if len(samples) and os.path.exists(TRAINING_FILE):
            self.weights = active_weights(cfg, training_data(cfg)[2], samples.shape[1])
        self.rows = metric.project(samples, self.weights)

    def __len__(self):
        return len(self.rows)

    def score(self, embedding):
        return float(np.max(self.rows @ metric.project(embedding.ravel(), self.weights)))


def load_allowed(cfg):
    owner = Gallery(cfg)
    if not owner:
        sys.exit("No enrolled face for this model. Run:  python facelock.py enroll")
    return owner


class AngleTrial:
    """Compare both pose checks on identical frames. No keyboard listener or lock requests."""
    def __init__(self, cfg, name, engine):
        self.cfg, self.engine = cfg, engine
        self.gallery = load_allowed(cfg)
        self.base = person_samples(name, engine.model)
        if not len(self.base):
            fail("Enroll this person before testing angles.")
        self.templates = metric.project(self.base, self.gallery.weights)
        self.frames = self.current = self.original = self.missing = self.multiple = 0
        self.unclear = self.weak = 0
        self.turns, self.samples = [], {}
        self.last_sample = -1
        self.checks = [TypingCheck(), TypingCheck()]
        self.timeouts = [0, 0]

    def tick(self, now):
        for i, check in enumerate(self.checks):
            if check.expired(now):
                self.timeouts[i] += 1
                check.since = None
            check.start(now)

    def assess(self, frame, captured):
        faces = self.engine.faces(frame)
        self.frames += 1
        self.missing += int(not faces)
        self.multiple += int(len(faces) > 1)
        old, new = [], []
        label = "No face detected" if not faces else "Only one person should be in view"
        for face in faces:
            view = face_view(face, self.cfg)
            value = None
            if view:
                row = self.engine.embed(frame, face)
                value = view_score(self.gallery.score(row), view, self.cfg)
            old.append(value if view == "front" else None)
            new.append(value)
            if len(faces) != 1:
                continue
            if not view:
                self.unclear += 1
                label = "Move closer or turn back slightly"
                continue
            # A match to a different allowed person cannot train this profile.
            score = float(np.max(self.templates @ metric.project(row, self.gallery.weights)))
            accepted = view_score(score, view, self.cfg)
            if accepted is None or accepted < self.cfg["match_threshold"] or not np.isfinite(score):
                self.weak += 1
                label = "Unverified   %.3f" % score
                continue
            self.current += 1
            self.original += int(view == "front")
            label = ("Front" if view == "front" else "Angle") + " matched   %.3f" % score
            if view != "front":
                self.turns.append(score)
                bucket = self.samples.setdefault(view, [])
                if (captured - self.last_sample >= 0.35 and len(bucket) < 8
                        and min(score, float(np.max(self.base @ row))) >= angle_cutoff(self.cfg)
                        and not any(float(other @ row) > 0.99999 for other in bucket)):
                    bucket.append(row)
                    self.last_sample = captured
        for check, scores in zip(self.checks, (old, new)):
            if not check.expired(time.monotonic()):
                check.verify(captured, scores, self.cfg)
        return label

    def report(self):
        return {"frames": self.frames, "original": self.original, "matched": self.current,
                "angles": len(self.turns), "no_face": self.missing, "multiple": self.multiple,
                "unclear": self.unclear, "weak": self.weak, "timeouts": self.timeouts,
                "angle_range": np.round([min(self.turns), max(self.turns)], 3).tolist() if self.turns else [],
                "angle_cutoff": angle_cutoff(self.cfg), "cutoff": self.cfg["match_threshold"]}


def angles_paused():
    if not is_paused():
        return False
    state = read_json(STATE_FILE, {})
    return not monitor_running() or (state.get("state") == "paused" and not state.get("keyboard_active"))


def guided_angles(cfg, name, save):
    """Read-only live comparison unless the user specifically selected Add angles."""
    if not angles_paused():
        fail("Pause FaceLock before testing head angles.")
    if name not in people():
        fail("Choose an enrolled person.")
    token = training_data(cfg)[2]
    trial = AngleTrial(cfg, name, FaceEngine(cfg))
    title = "FaceLock  |  Head angles  |  Locking paused"
    cv2.namedWindow(title, cv2.WINDOW_AUTOSIZE)
    cv2.setWindowProperty(title, cv2.WND_PROP_TOPMOST, 1)
    start = threading.Event()
    cv2.setMouseCallback(title, lambda event, *_: start.set() if event == cv2.EVENT_LBUTTONUP else None)
    feed = CameraFeed()
    steps = [(5, "Look at the camera"), (11, "Turn slowly to one side"),
             (17, "Turn slowly to the other side"), (22, "Look slightly down, then up"),
             (28, "Look at your screen as usual")]

    def show(prompt, message, frame=None):
        canvas = np.full((592, 640, 3), (36, 31, 26), np.uint8)
        if frame is not None:
            canvas[54:534] = cv2.resize(cv2.flip(frame, 1), (640, 480))
        else:
            cv2.putText(canvas, "Head angle training" if save else "Head angle preview",
                        (102, 300), cv2.FONT_HERSHEY_SIMPLEX, 1.2, (255, 202, 119), 2, cv2.LINE_AA)
        for text, y in ((prompt, 35), (message, 570)):
            cv2.putText(canvas, text, (14, y), cv2.FONT_HERSHEY_SIMPLEX, 0.65, (246, 239, 230), 2, cv2.LINE_AA)
        cv2.imshow(title, canvas)
        if cv2.waitKey(20) & 255 in (27, ord("q")) or cv2.getWindowProperty(title, cv2.WND_PROP_VISIBLE) < 1:
            fail("Cancelled. No samples saved.")
        if not is_paused():
            fail("FaceLock resumed. Capture stopped without saving.")

    try:
        until = time.monotonic() + 120
        print("Head angle window ready. Click to start.", file=sys.stderr, flush=True)
        while not start.is_set():
            if time.monotonic() >= until:
                fail("Timed out. No samples saved.")
            show("Click to start   /   Esc to cancel",
                 "Save verified vectors locally. No photos." if save else "Preview only. No samples saved.")
        if not angles_paused():
            fail("Pause FaceLock before testing head angles.")
        opened = time.monotonic()
        feed.request(cfg["camera"])
        first = previous = None
        image, label = None, "Starting camera"
        while True:
            now = time.monotonic()
            frame, stamp, status = feed.snapshot()
            if first is None:
                if frame is None:
                    if now - opened > 16:
                        fail(camera_error(cfg["camera"], "picture"))
                    show("Waiting for camera", status)
                    continue
                first = now
            elapsed = now - first
            if elapsed >= steps[-1][0]:
                break
            trial.tick(now)
            if frame is not None and stamp != previous:
                previous, image = stamp, frame
                label = trial.assess(frame, stamp)
            if frame is None or now - stamp > 0.6:
                image, label = None, "Waiting for fresh video"
            end, prompt = next(step for step in steps if elapsed < step[0])
            show(f"{prompt}    {int(end - elapsed) + 1}s", label + "    /    Esc to cancel", image)
    finally:
        feed.request(None)
        cv2.destroyAllWindows()
        until = time.monotonic() + 2
        while multiprocessing.active_children() and time.monotonic() < until:
            time.sleep(0.05)
    if not angles_paused():
        fail("FaceLock resumed. Capture stopped without saving.")
    rows = [row for bucket in trial.samples.values() for row in bucket]
    added = save_angles(cfg, name, rows, token) if save else 0
    out({"ok": True, **trial.report(), "added": added, "first_frame_sec": round(first - opened, 2)})


def cmd_test(cfg, args):
    cfg = runtime_config(cfg)
    eng, owner = FaceEngine(cfg), load_allowed(cfg)
    cap = open_camera(args.camera)
    if cap is None:
        sys.exit(camera_error(args.camera))
    print("Preview only - nothing will be locked. Press Q to quit.")
    track, track_time = None, 0.0
    while True:
        frame = grab(cap)
        if frame is None:
            continue
        now = time.time()
        if track is not None and now - track_time > cfg["track_timeout_sec"]:
            track = None
        near, scores = look(eng, owner, frame, cfg)
        me = pick_owner(near, scores, track, cfg)
        if me is not None and scores[me] is not None:
            track, track_time = near[me], now
        for i, (f, s) in enumerate(zip(near, scores)):
            x, y, w, h = map(int, f[:4])
            score = "unclear" if s is None else f"{s:.2f}"
            if i == me:
                color, label = (0, 200, 0), f"ALLOWED {score}"
            elif s is not None and s >= cfg["match_threshold"]:
                color, label = (0, 200, 0), f"allowed? {score}"
            else:
                color, label = (0, 0, 255), f"NEW {score}"
            label += " y%.2f p%.2f" % pose(f)
            cv2.rectangle(frame, (x, y), (x + w, y + h), color, 2)
            cv2.putText(frame, label, (x, y - 8), cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2)
        cv2.imshow("FaceLock test", frame)
        if cv2.waitKey(1) & 0xFF in (ord("q"), 27):
            break
    cap.release(); cv2.destroyAllWindows()


def data_version():
    """Changes whenever the config or anybody's samples change: the monitor then reloads both."""
    return tuple(os.stat(p).st_mtime_ns if os.path.exists(p) else 0
                 for p in (CONFIG_FILE, STAMP_FILE, TRAINING_FILE))


def request_lock(feed):
    """Wait for Windows or macOS to confirm the lock before counting any later unlock."""
    if not lock_workstation():
        return False
    for _ in range(30):
        if is_session_locked() is True:
            feed.request(None)
            return True
        time.sleep(0.1)
    return False


def log_observed_lock(cfg, feed, kind, score, model, crop=None, embedding=None, *, reason=None):
    if not request_lock(feed):
        logging.warning("Could not confirm the requested workstation lock (%s)", kind)
        return None
    locked_at = time.monotonic()
    try:
        lock_id = record_lock(cfg, kind, score, model, crop, embedding, reason=reason)
    except (OSError, cv2.error):
        logging.exception("Could not save FaceLock event")
        lock_id = None
    return lock_id, locked_at, kind


def cmd_run(cfg, args):
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO, format="%(asctime)s %(message)s")
    # Single instance: a second "run" (e.g. login task + manual start) exits immediately.
    if not acquire_single_instance():
        logging.info("Another FaceLock monitor is already running - exiting")
        return
    cfg = runtime_config(cfg)
    eng, owner = FaceEngine(cfg), load_allowed(cfg)
    logging.info("FaceLock started (camera %s, model %s, threshold %.3f, %d samples)",
                 args.camera, eng.model, cfg["match_threshold"], len(owner))
    start_hotkey_listener()
    purge_events(cfg)
    stats, version, last_purge = Stats(), data_version(), time.time()
    camera = args.camera
    feed = CameraFeed()
    keyboard = KeyboardActivity()
    typing = TypingCheck()
    keyboard_active = False
    camera_started, active_camera, last_frame = None, None, None
    unlock_startup_until = None
    next_check = 0.0
    strikes = unclear = 0
    track, track_time = None, 0.0   # last box of the allowed person's face, followed across frames
    was_locked = False
    pending_lock = None       # (lock id, time, reason) for an observed FaceLock lock
    signins = []
    grace_until = trust_until = 0.0
    state = None
    while True:
        try:
            now = time.time()
            tick = time.monotonic()
            if data_version() != version:
                # The app changed the settings, the model, or somebody's samples: pick them up.
                version = data_version()
                new_cfg = runtime_config(load_config())
                new_owner = Gallery(new_cfg)
                if len(new_owner):
                    if active_model(new_cfg) != eng.model:
                        eng = FaceEngine(new_cfg)
                    if new_cfg["camera"] != cfg["camera"]:
                        camera = new_cfg["camera"]
                    if (not np.array_equal(new_owner.weights, owner.weights)
                            or detection_rules(new_cfg, new_cfg["match_threshold"]) != detection_rules(cfg, cfg["match_threshold"])):
                        strikes = unclear = 0
                        track = None
                        next_check = tick
                    if any(new_cfg[key] != cfg[key] for key in TRUST_KEYS):
                        signins, trust_until = [], 0.0
                    if new_cfg["lock_on_camera_loss"] and not cfg["lock_on_camera_loss"]:
                        camera_started = tick
                    cfg, owner, eng.cfg = new_cfg, new_owner, new_cfg
                    logging.info("Reloaded (model %s, threshold %.3f, %d samples)", eng.model, cfg["match_threshold"], len(owner))
                else:
                    logging.warning("Ignored a change that left nobody enrolled for model %s", active_model(new_cfg))
            if now - last_purge > 3600:
                purge_events(cfg); last_purge = now
            stats.flush()

            locked, paused = is_session_locked(), is_paused()
            just_unlocked = was_locked and locked is False
            if just_unlocked:
                grace_until = tick + cfg["unlock_grace_sec"]
            if locked is not None:
                was_locked = locked

            if pending_lock and locked is False:
                lock_id, locked_at, reason = pending_lock
                pending_lock = None
                if lock_id:
                    try:
                        update_event(lock_id, signin_after=round(tick - locked_at, 1))
                    except (OSError, SystemExit):
                        logging.warning("Could not update FaceLock event %s", lock_id)
                # Only a lock requested and confirmed by this monitor sets pending_lock.
                # Consume it once, regardless of which automatic rule caused the lock.
                if cfg["trust_enabled"] and not paused:
                    window = cfg["trust_window_min"] * 60
                    signins = [t for t in signins if tick - t < window] + [tick]
                    logging.info("Session unlocked after FaceLock (%s, %d of %d)", reason, len(signins), cfg["trust_after_signins"])
                    if len(signins) >= cfg["trust_after_signins"]:
                        trust_until = tick + cfg["trust_minutes"] * 60
                        signins = []
                        logging.info("All FaceLock rules paused for %d min", cfg["trust_minutes"])
                        notify(f"All FaceLock rules are paused. Checks will resume in {cfg['trust_minutes']} minutes.")

            if trust_until and tick >= trust_until:
                trust_until = 0.0
                logging.info("FaceLock automatic pause ended")

            new_state = ("paused" if paused else "inactive" if locked is None else "locked" if locked else
                         "trusted" if tick < trust_until else "watching")
            watching = new_state == "watching"
            want_keyboard = cfg["lock_on_unverified_input"] and watching
            ready = keyboard.enable(want_keyboard)
            state_changed = new_state != state
            if state_changed or ready != keyboard_active:
                state = new_state
                keyboard_active = ready
                set_state(state, now + trust_until - tick if state == "trusted" else None, keyboard_active)
            if not want_keyboard:
                typing.since = None

            desired_camera = camera if watching else None
            if state_changed or desired_camera != active_camera:
                standby = camera if new_state in ("locked", "trusted") else None
                feed.request(desired_camera, standby=standby)
            if desired_camera != active_camera:
                active_camera = desired_camera
                camera_started = tick if watching else None
                unlock_startup_until = tick + CAMERA_STARTUP_SEC if just_unlocked and watching else None
                last_frame = None
            if not watching:
                strikes = unclear = 0
                track = None
                time.sleep(1)
                continue

            frame, last_usable, camera_status = feed.snapshot()
            # Only the camera request immediately following an observed unlock
            # can defer typing. Retries and repeated keys share its original limit.
            if camera_status != "starting" or (unlock_startup_until is not None and tick >= unlock_startup_until):
                unlock_startup_until = None
            if want_keyboard and keyboard.activity():
                typing.start(tick, unlock_startup_until)
            if unlock_startup_until is None:
                typing.video_ready(last_usable or tick)
            healthy_since = max(camera_started, last_usable or camera_started)
            timeout = cfg["camera_loss_sec"]
            if camera_status == "starting":
                timeout = max(timeout, CAMERA_STARTUP_SEC)
            camera_lost = cfg["lock_on_camera_loss"] and tick - healthy_since >= timeout
            if camera_lost or typing.expired(tick):
                reason = "camera" if camera_lost else "keyboard"
                logging.info("Unable to verify presence (%s) - locking workstation (camera %s, %s, %.1fs since usable video or start)",
                             reason, camera, camera_status, tick - healthy_since)
                detail = {"starting": "startup", "dark or uniform": "dark", "repeated frame": "frozen",
                          "open or read failed": "offline"}.get(camera_status)
                if detail is None:
                    detail = "no_fresh_frame" if camera_lost else typing.reason
                pending_lock = log_observed_lock(cfg, feed, reason, None, eng.model, reason=detail)
                if pending_lock:
                    was_locked, active_camera = True, None
                    typing.since = None
                    keyboard.enable(False)
                strikes = unclear = 0
                track = None
                time.sleep(0.2)
                continue
            delay = 0.05 if want_keyboard else 0.2
            face_checks = tick >= grace_until
            if not face_checks:
                strikes = unclear = 0
                track = None
            scheduled = face_checks and tick >= next_check
            # A single tap must survive until a fresh frame or the deadline, even
            # during the unlock grace period or with a long passive interval.
            if not scheduled and typing.since is None:
                time.sleep(min(delay, next_check - tick) if face_checks else delay)
                continue
            if frame is None or frame is last_frame:
                time.sleep(delay)
                continue
            last_frame = frame
            try:
                checking_typing = typing.since is not None
                near, scores = look(eng, owner, frame, cfg, include_distant=checking_typing)
            except Exception:
                logging.exception("Could not verify a camera frame")
                time.sleep(delay)
                continue
            if not typing.expired(time.monotonic()):
                typing.verify(last_usable, scores, cfg)
            if not scheduled:
                time.sleep(delay)
                continue
            if checking_typing:
                # The passive rules still use their own distance and timing settings.
                nearby = [(f, s) for f, s in zip(near, scores) if f[2] >= cfg["min_face_width"]]
                near, scores = [f for f, _ in nearby], [s for _, s in nearby]
            next_check = tick + cfg["check_interval_sec"]
            if track is not None and now - track_time > cfg["track_timeout_sec"]:
                track = None
            me = pick_owner(near, scores, track, cfg)
            if me is not None and scores[me] is not None:
                track, track_time = near[me], now
                stats.add(scores[me], now)
            others = newcomers(scores, me, cfg)
            clear = [s for s in others if s is not None]
            strikes = strikes + 1 if clear else 0
            unclear = unclear + 1 if others else 0
            clear_rule = cfg["lock_on_clear_face"] and strikes >= cfg["strikes_to_lock"]
            unverified_rule = cfg["lock_on_unverified_face"] and unclear >= cfg["unclear_strikes_to_lock"]
            if clear_rule or unverified_rule:
                who = offender(scores, me, cfg)
                crop = eng.align(frame, near[who]) if who is not None else None
                if clear:
                    logging.info("Unknown face (score %.2f) - locking workstation", min(clear))
                    pending_lock = log_observed_lock(cfg, feed, "clear", min(clear), eng.model, crop,
                                                     eng.embed_crop(crop) if crop is not None else None)
                else:
                    logging.info("New face that could not be checked for %d checks - locking workstation", unclear)
                    pending_lock = log_observed_lock(cfg, feed, "unclear", None, eng.model, crop)
                strikes = unclear = 0
                track = None
                if pending_lock:
                    was_locked, active_camera = True, None
                    typing.since = None
                    keyboard.enable(False)
                else:
                    time.sleep(0.3)
                continue
            time.sleep(min(delay, cfg["check_interval_sec"]))
        except Exception:
            logging.exception("error in monitor loop")
            time.sleep(0.2 if cfg["lock_on_unverified_input"] or cfg["lock_on_camera_loss"] else 5)


# ---------- Commands for the app ----------
def cmd_status(cfg, args):
    specs, model = model_specs(cfg), active_model(cfg)
    now = time.time()
    running = monitor_running()
    state = read_json(STATE_FILE, {})
    events = list_events(1000)
    week = [e for e in events if now - e["time"] < 7 * 86400]
    hours = read_json(STATS_FILE, {}).get("hours", {})
    recent = [hours[h] for h in sorted(hours)[-24:]]
    checks = sum(h["checks"] for h in recent)
    out({
        "ok": True,
        "version": VERSION,
        "home": HOME,
        "running": running,
        "keyboard_active": bool(running and state.get("keyboard_active")),
        "keyboard_supported": IS_WINDOWS,
        "monitor_version": state.get("version") if running else None,
        "state": (state.get("state") if running else "stopped") or "watching",
        "state_until": state.get("until") if running else None,
        "paused": is_paused(),
        "model": model,
        "threshold": specs[model]["threshold"],
        "camera": cfg["camera"],
        "keep_lock_photos": cfg["keep_lock_photos"],
        "photo_days": cfg["photo_days"],
        "strikes_to_lock": cfg["strikes_to_lock"],
        "detection_rules": detection_rules(cfg, specs[model]["threshold"]),
        "training": training_status(cfg),
        "people": [{"name": n, "samples": {m: int(len(person_samples(n, m))) for m in specs}, "crops": len(person_crops(n))}
                   for n in people()],
        "models": [{"id": m, "builtin": s["builtin"], "path": s["path"], "exists": os.path.exists(s["path"]),
                    "threshold": s["threshold"], "dim": s.get("dim"), "active": m == model,
                    "samples": int(len(allowed_samples(m)[0]))} for m, s in specs.items()],
        "locks": {
            "day": sum(1 for e in events if now - e["time"] < 86400),
            "week": len(week),
            "false_week": sum(1 for e in week if is_false_lock(e)),
            "to_review": sum(1 for e in events if e.get("kind", "clear") in FACE_EVENTS and not e.get("label")),
        },
        # The allowed person's match scores while in view, last 24 recorded hours.
        "score": {"checks": checks, "typical": round(sum(h["sum"] for h in recent) / checks, 3) if checks else None,
                  "lowest": min((h["min"] for h in recent), default=None)},
        "hours": [{"hour": h, "checks": hours[h]["checks"], "average": round(hours[h]["sum"] / hours[h]["checks"], 3),
                   "lowest": hours[h]["min"]} for h in sorted(hours)[-48:] if hours[h]["checks"]],
    })


def cmd_events(cfg, args):
    out({"ok": True, "events": list_events(200)})


def cmd_photo(cfg, args):
    path = event_path(args.target, "jpg")
    if not os.path.exists(path):
        fail("No photo is stored for that lock.")
    with open(path, "rb") as f:
        out({"ok": True, "jpeg_base64": base64.b64encode(f.read()).decode("ascii")})


def cmd_label(cfg, args):
    event = read_event(args.target)
    if event["kind"] not in FACE_EVENTS:
        fail("This lock has no face to review.")
    if event.get("label"):
        fail(f"That lock is already marked as {event['label']}.")
    photo = event_path(args.target, "jpg")
    crop = cv2.imread(photo) if os.path.exists(photo) else None
    learned = 0
    if args.stranger:
        label = "stranger"
        if event.get("embedding"):
            # Numbers only: strangers' embeddings measure how well a threshold keeps others out.
            os.makedirs(P("strangers"), exist_ok=True)
            path = P("strangers", event["model"] + ".npy")
            new = np.asarray([event["embedding"]], np.float32)
            np.save(path, np.vstack([np.load(path), new]) if os.path.exists(path) else new)
            touch_samples()
    elif args.person:
        label = check_name(args.person)
        # Only a face that was looking at the camera makes a good sample.
        if event["kind"] == "clear":
            if crop is not None:
                specs = model_specs(cfg)
                add_crops(FaceEngine(cfg, models=list(specs)), label, [crop], list(specs))
                learned = 1
            elif event.get("embedding"):
                append_embeddings(label, event["model"], [event["embedding"]])
                learned = 1
    else:
        fail("Say who it was: --person NAME or --stranger.")
    if os.path.exists(photo):
        os.remove(photo)  # kept as that person's sample, or no longer needed
    update_event(args.target, label=label)
    out({"ok": True, "label": label, "learned": learned})


def cmd_person_remove(cfg, args):
    name = check_name(args.target)
    if not os.path.isdir(P("people", name)):
        fail(f"No allowed person named {name}.")
    model = active_model(cfg)
    others = sum(len(person_samples(n, model)) for n in people() if n != name)
    if not others:
        fail("That would leave nobody FaceLock recognises, so it would lock everyone. Add another person first, or pause FaceLock.")
    shutil.rmtree(P("people", name))
    touch_samples()
    out({"ok": True, "removed": name})


def cmd_person_rename(cfg, args):
    old, new = check_name(args.target), check_name(args.value)
    if not os.path.isdir(P("people", old)):
        fail(f"No allowed person named {old}.")
    if new.lower() in (n.lower() for n in people()):
        fail(f"There is already a person named {new}.")
    os.rename(P("people", old), P("people", new))
    touch_samples()
    out({"ok": True, "renamed": new})


def cmd_model_add(cfg, args):
    name = check_name(args.name)
    path = os.path.abspath(args.target or "")
    if name == BUILTIN_MODEL or name in cfg.get("models", {}):
        fail(f"A model named {name} already exists.")
    if not os.path.isfile(path) or not path.lower().endswith(".onnx"):
        fail("Give the path of an .onnx face-embedding model.")
    try:
        net = load_embedder(path)
        net.setInput(cv2.dnn.blobFromImage(np.zeros((112, 112, 3), np.uint8), 1 / 127.5, (112, 112), (127.5, 127.5, 127.5), swapRB=True))
        dim = int(np.asarray(net.forward()).size)
    except cv2.error as e:
        fail(f"OpenCV could not run that model on a 112x112 face crop: {str(e).splitlines()[-1].strip()}")
    if not 64 <= dim <= 4096:
        fail(f"That model returns {dim} numbers per face; a face-embedding model returns 64 to 4096.")
    cfg.setdefault("models", {})[name] = {"path": path, "threshold": 0.3, "dim": dim}
    save_config(cfg)
    counts = reembed(FaceEngine(cfg, models=[name]), name)
    out({"ok": True, "model": name, "dim": dim, "samples": counts})


def cmd_model_use(cfg, args):
    name = args.target
    if name not in model_specs(cfg):
        fail(f"No model named {name}.")
    samples, _ = allowed_samples(name)
    if len(samples) < 10:
        fail(f"Only {len(samples)} face samples exist for {name}; FaceLock would lock everyone. "
             "Add samples for it first (Add samples captures them for every model).")
    cfg["model"] = name
    save_config(cfg)
    out({"ok": True, "model": name})


def cmd_model_remove(cfg, args):
    name = args.target
    if name not in cfg.get("models", {}):
        fail(f"No removable model named {name}.")
    if active_model(cfg) == name:
        fail("That model is in use. Switch to another model first.")
    del cfg["models"][name]
    save_config(cfg)
    for person in people():
        for path in (P("people", person, name + ".npy"), angle_path(person, name)):
            if os.path.exists(path):
                os.remove(path)
    out({"ok": True, "removed": name})


SETTINGS = {
    "threshold": lambda v: min(max(float(v), 0.05), 0.95),
    "keep_lock_photos": lambda v: str(v).lower() in ("1", "true", "yes", "on"),
    "photo_days": lambda v: min(max(int(v), 1), 30),
    "strikes_to_lock": lambda v: min(max(int(v), 1), 10),
    "camera": lambda v: min(max(int(v), 0), 9),
}


def cmd_set(cfg, args):
    key = args.target
    if key not in SETTINGS or args.value is None:
        fail(f"Settable: {', '.join(SETTINGS)}.")
    try:
        value = SETTINGS[key](args.value)
    except ValueError:
        fail(f"Not a valid value for {key}.")
    if key == "threshold":
        set_threshold(cfg, active_model(cfg), value)
    else:
        cfg[key] = value
    save_config(cfg)
    if key in ("keep_lock_photos", "photo_days"):
        if key == "keep_lock_photos" and not value:
            cfg = dict(cfg, photo_days=0)  # turning photos off deletes the ones kept so far
        purge_events(cfg)
    out({"ok": True, key: value})


def cmd_save_rules(cfg, args):
    try:
        if not args.target or len(args.target) > 4096:
            raise ValueError
        request = json.loads(args.target)
        rules = request["rules"]
        if not isinstance(rules, dict) or rules.keys() != set(RULE_KEYS):
            raise ValueError
        model, previous = request["model"], request["previous"]
    except (ValueError, KeyError, TypeError):
        fail("Send a complete set of FaceLock detection rules.")
    for key, (label, low, high, types) in RULE_LIMITS.items():
        value = rules[key]
        if type(value) not in types or not low <= value <= high:
            fail(f"{label} must be {'a whole number' if types == (int,) else 'a number'} from {low} to {high}.")
    if any(type(rules[key]) is not bool for key in RULE_SWITCHES):
        fail("Each locking rule must be either enabled or disabled.")
    if rules["lock_on_unverified_input"] and not IS_WINDOWS:
        fail("Keyboard verification requires Windows.")

    active = active_model(cfg)
    current = detection_rules(cfg, model_specs(cfg)[active]["threshold"])
    if model != active or previous != current:
        fail("The active model or detection rules changed. Reload the current rules and try again.")
    set_threshold(cfg, model, rules["threshold"])
    cfg.update({key: value for key, value in rules.items() if key != "threshold"})
    try:
        save_config(cfg)
    except OSError:
        fail("FaceLock could not save the rules. Check that the FaceLock folder is writable.")
    out({"ok": True, "detection_rules": rules})


def best_threshold(me, others):
    """Threshold with the lowest average of 'you rejected' and 'others accepted' rates."""
    me, others = np.asarray(me), np.asarray(others)
    cands = np.unique(np.concatenate([me, others]))
    errs = [(np.mean(me < t) + np.mean(others >= t)) / 2 for t in cands]
    return float(cands[int(np.argmin(errs))])


def evaluate_model(cfg, model):
    """How well `model` separates the allowed people from labelled strangers, from stored embeddings."""
    spec = model_specs(cfg)[model]
    weights = Gallery(cfg).weights if model == active_model(cfg) else None
    genuine = []
    for name in people():
        s = person_samples(name, model)
        if len(s) >= 2:
            s = metric.project(s, weights)
            sim = s @ s.T
            np.fill_diagonal(sim, -1)
            genuine += [float(x) for x in sim.max(axis=1)]  # each sample against the person's other samples
    allowed, _ = allowed_samples(model)
    allowed = metric.project(allowed, weights)
    strangers = stranger_samples(model)
    if len(strangers):
        strangers = metric.project(strangers, weights)
    impostor = [float(x) for x in (strangers @ allowed.T).max(axis=1)] if len(strangers) and len(allowed) else []
    t = spec["threshold"]
    result = {"id": model, "threshold": t, "samples": int(len(allowed)), "strangers": int(len(strangers)), "suggested": None}
    if genuine:
        g = np.asarray(genuine)
        result["you"] = {"median": round(float(np.median(g)), 3), "worst5": round(float(np.percentile(g, 5)), 3),
                         "rejected": round(float(np.mean(g < t)), 4)}
    if impostor:
        i = np.asarray(impostor)
        result["others"] = {"median": round(float(np.median(i)), 3), "highest5": round(float(np.percentile(i, 95)), 3),
                            "accepted": round(float(np.mean(i >= t)), 4)}
    if weights is None and len(genuine) >= 10 and len(impostor) >= 5:
        result["suggested"] = round(best_threshold(genuine, impostor), 3)
    return result


def cmd_evaluate(cfg, args):
    out({"ok": True, "models": [evaluate_model(cfg, m) for m in model_specs(cfg)]})


def cmd_restart(cfg, args):
    import subprocess
    if IS_MAC:
        r = subprocess.run(["/bin/launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LAUNCH_LABEL}"], capture_output=True, text=True)
        if r.returncode != 0:
            fail("FaceLock isn't set to start at sign-in yet. Use Update FaceLock (it runs install.sh) once somebody is enrolled.")
        out({"ok": True})
        return
    flags = 0x08000000  # CREATE_NO_WINDOW
    subprocess.run(["schtasks", "/End", "/TN", "FaceLock"], capture_output=True, creationflags=flags)
    time.sleep(1)
    r = subprocess.run(["schtasks", "/Run", "/TN", "FaceLock"], capture_output=True, text=True, creationflags=flags)
    if r.returncode != 0:
        fail("FaceLock isn't set to start at sign-in yet. Use Update FaceLock (it runs install.ps1) once somebody is enrolled.")
    out({"ok": True})


COMMANDS = {
    "train": cmd_train, "apply-training": cmd_train, "reset-training": cmd_reset_training,
    "cameras": cmd_cameras, "enroll": cmd_enroll, "test": cmd_test, "run": cmd_run,
    "status": cmd_status, "events": cmd_events, "photo": cmd_photo, "label": cmd_label,
    "person-remove": cmd_person_remove, "person-rename": cmd_person_rename, "model-add": cmd_model_add, "model-use": cmd_model_use,
    "model-remove": cmd_model_remove, "set": cmd_set, "save-rules": cmd_save_rules, "evaluate": cmd_evaluate, "restart": cmd_restart,
}


def main():
    cfg = load_config()
    migrate_v1()
    p = argparse.ArgumentParser(description="Lock the computer when an unknown face is seen.")
    p.add_argument("command", choices=[*COMMANDS, "pause", "resume"])
    p.add_argument("target", nargs="?", help="lock id, person, model name/path or setting, depending on the command")
    p.add_argument("value", nargs="?", help="set: the new value")
    p.add_argument("--camera", type=int, default=cfg["camera"])
    p.add_argument("--add", action="store_true", help="enroll: add samples instead of replacing them")
    p.add_argument("--angles", action="store_true", help="enroll: guided angle test, --add saves verified training vectors")
    p.add_argument("--person", help="enroll / label: the allowed person's name")
    p.add_argument("--stranger", action="store_true", help="label: it was nobody allowed")
    p.add_argument("--name", help="model-add: the name to give the model")
    args = p.parse_args()
    if args.command == "pause":
        open(PAUSE_FILE, "w").close()
        out({"ok": True, "paused": True})
    elif args.command == "resume":
        if os.path.exists(PAUSE_FILE):
            os.remove(PAUSE_FILE)
        out({"ok": True, "paused": False})
    else:
        COMMANDS[args.command](cfg, args)


if __name__ == "__main__":
    main()
