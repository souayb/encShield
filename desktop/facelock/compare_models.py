"""Compare SFace (current) and AdaFace IR-101 on your own webcam:  python compare_models.py [--camera N]

1. Enroll: look at the camera; 25 samples are taken and embedded by both models from the same frames.
2. Then press a key for what the camera sees, and act normally (hand on face, look down, turn away):
     1 = only YOU in view     2 = only OTHER people in view     0 = not recording     Q = quit and report
Nothing is saved, owner.npy is untouched, nothing gets locked.
"""
import argparse
import os

import cv2
import numpy as np

from facelock import HERE, FaceEngine, grab, load_config, open_camera

ADA_MODEL = os.path.join(HERE, "models", "adaface_ir101_webface12m.onnx")


class AdaFace:
    def __init__(self):
        self.net = cv2.dnn.readNetFromONNX(ADA_MODEL)

    def embed(self, aligned):
        # aligned: 112x112 BGR crop from SFace's alignCrop (same 5-point template AdaFace was trained on).
        self.net.setInput(cv2.dnn.blobFromImage(aligned, 1 / 127.5, (112, 112), (127.5, 127.5, 127.5), swapRB=True))
        f = self.net.forward().ravel()
        return f / np.linalg.norm(f)


def best_threshold(me, others):
    """Threshold with the lowest average of 'you rejected' and 'others accepted' rates."""
    me, others = np.asarray(me), np.asarray(others)
    cands = np.unique(np.concatenate([me, others]))
    errs = [(np.mean(me < t) + np.mean(others >= t)) / 2 for t in cands]
    return float(cands[int(np.argmin(errs))])


def report(name, me, others, current=None):
    if not me:
        print(f"{name}: no frames labelled 1 (you)")
        return
    me = np.asarray(me)
    line = f"{name:8} you: median {np.median(me):.2f}, worst 5% {np.percentile(me, 5):.2f}"
    if others:
        o = np.asarray(others)
        t = best_threshold(me, o)
        line += (f" | others: median {np.median(o):.2f}, highest 5% {np.percentile(o, 95):.2f}"
                 f" | best threshold {t:.2f}: you rejected {np.mean(me < t):.1%}, others accepted {np.mean(o >= t):.1%}")
    if current is not None:
        line += f" | at your threshold {current:.2f}: you rejected {np.mean(me < current):.1%}"
        if others:
            line += f", others accepted {np.mean(np.asarray(others) >= current):.1%}"
    print(line)


def main():
    cfg = load_config()
    p = argparse.ArgumentParser()
    p.add_argument("--camera", type=int, default=cfg["camera"])
    args = p.parse_args()
    if not os.path.exists(ADA_MODEL):
        raise SystemExit(f"Missing {ADA_MODEL} - export it first (see README, 'Comparing models').")
    eng, ada = FaceEngine(cfg), AdaFace()
    cap = open_camera(args.camera)
    if cap is None:
        raise SystemExit(f"Cannot open camera {args.camera}")

    def embed_both(frame, face):
        return eng.embed(frame, face).ravel(), ada.embed(eng.rec.alignCrop(frame, face))

    enroll_s, enroll_a = [], []
    scores = {"sface": {1: [], 2: []}, "adaface": {1: [], 2: []}}
    label, misses = 0, 0
    print("Enrolling: look at the camera, turn your head slightly. Then label with 1 / 2 / 0, Q to finish.")
    while True:
        frame = grab(cap)
        if frame is None:
            misses += 1
            if misses > 50:
                raise SystemExit("Camera gives no picture. Is the FaceLock monitor using it? Run: python facelock.py pause")
            continue
        misses = 0
        near = [f for f in eng.faces(frame) if f[2] >= cfg["min_face_width"]]
        if len(enroll_s) < 25:
            if len(near) == 1:
                s, a = embed_both(frame, near[0])
                enroll_s.append(s); enroll_a.append(a)
            status = f"ENROLLING {len(enroll_s)}/25 - only you in view"
        else:
            status = {0: "0: not recording", 1: "1: recording YOU", 2: "2: recording OTHERS"}[label]
            status += f"  (you {len(scores['sface'][1])}, others {len(scores['sface'][2])})"
            for f in near:
                s, a = embed_both(frame, f)
                ss, sa = float(np.max(np.array(enroll_s) @ s)), float(np.max(np.array(enroll_a) @ a))
                if label:
                    scores["sface"][label].append(ss); scores["adaface"][label].append(sa)
                x, y, w, h = map(int, f[:4])
                cv2.rectangle(frame, (x, y), (x + w, y + h), (255, 200, 0), 2)
                cv2.putText(frame, f"SFace {ss:.2f}  Ada {sa:.2f}", (x, y - 8),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 200, 0), 2)
        cv2.putText(frame, status, (10, 30), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 255, 255), 2)
        cv2.imshow("FaceLock compare", frame)
        k = cv2.waitKey(1) & 0xFF
        if k in (ord("q"), 27):
            break
        if k in (ord("0"), ord("1"), ord("2")) and len(enroll_s) >= 25:
            label = k - ord("0")
    cap.release(); cv2.destroyAllWindows()
    print("\nHigher 'you' scores and lower 'others' scores are better; the gap between them is what matters.")
    report("SFace", scores["sface"][1], scores["sface"][2], cfg["match_threshold"])
    report("AdaFace", scores["adaface"][1], scores["adaface"][2])


if __name__ == "__main__":
    main()
