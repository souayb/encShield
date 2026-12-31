"""Run with python facelock/test_metric_training.py. No camera or real samples."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import facelock as fl
import metric_training as metric


def samples(axis, sign, count):
    # Shared nuisance coordinates vary more than the identity-bearing feature.
    rng = np.random.default_rng(42 + axis + count)
    x = rng.normal(size=(count, 12))
    x[:, axis] = 0
    x /= np.linalg.norm(x, axis=1, keepdims=True)
    x[:, axis] = sign * 1.1
    return (x / np.linalg.norm(x, axis=1, keepdims=True)).astype(np.float32)


class MetricTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = Path(directory.name)
        env = patch.multiple(fl, HOME=str(home), CONFIG_FILE=str(home / "config.json"),
                             STAMP_FILE=str(home / ".stamp"), REC_MODEL=str(home / "sface.onnx"),
                             TRAINING_FILE=str(home / "training.json"))
        env.start()
        self.addCleanup(env.stop)
        self.cfg = fl.load_config()
        self.person = samples(0, 1, 24)
        self.strangers = samples(0, -1, 9)
        fl.append_embeddings("Owner", "sface", self.person)
        (home / "strangers").mkdir()
        np.save(home / "strangers" / "sface.npy", self.strangers)

    def invoke(self, command, value=None, model="sface"):
        args = SimpleNamespace(command=command, target=model, value=value)
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            fl.COMMANDS[command](self.cfg, args)
        return json.loads(stdout.getvalue())

    def test_angle_positives_are_held_out_and_never_granted_access_directly(self):
        token = self.invoke("train")["token"]
        old = fl.Gallery(self.cfg).rows.copy()
        turns = samples(0, 1, 12)
        self.assertEqual(fl.save_angles(self.cfg, "Owner", turns, token), 12)
        self.assertTrue(np.array_equal(old, fl.Gallery(self.cfg).rows))
        self.assertEqual(fl.person_crops("Owner"), [])
        self.assertEqual(fl.training_status(self.cfg)["angles"], 12)
        with self.assertRaises(SystemExit):
            self.invoke("apply-training", token)
        with patch.object(metric, "fit", wraps=metric.fit) as fit:
            result = self.invoke("train")
        self.assertEqual(result["angles"], 12)
        self.assertEqual(result["angle_cutoff"], 0.55)
        self.assertEqual(result["allowed"], len(old))
        self.assertNotEqual(token, result["token"])
        self.assertIn("angle_rejected", result["after"])
        for i in range(metric.FOLDS):
            group = fit.call_args_list[i].args[0][0]
            self.assertEqual(len(group), 24)
            for held in np.array_split(turns, metric.FOLDS)[i]:
                self.assertLess(float((group @ held).max()), .99999)
        self.assertEqual(len(fit.call_args_list[-1].args[0][0]), 36)
        self.assertEqual(fl.save_angles(self.cfg, "Owner", turns, result["token"]), 0)
        with self.assertRaises(SystemExit):
            fl.save_angles(self.cfg, "Owner", self.strangers, result["token"])
        self.assertFalse(os.path.exists(fl.TRAINING_FILE))

    def test_angle_regression_blocks_application(self):
        base = np.tile([1., 0.], (12, 1))
        neg = np.tile([-.1, np.sqrt(.99)], (3, 1))
        angles = np.tile([.46, np.sqrt(1-.46**2)], (6, 1))
        with patch.object(metric, "fit", return_value=np.array([.65, 1.35])):
            _, report = metric.compare([base], neg, .30, angles=[angles], angle_cutoff=.45)
        self.assertEqual(report["before"]["angle_rejected"], 0)
        self.assertEqual(report["after"]["angle_rejected"], len(angles))
        self.assertFalse(report["eligible"])

    def test_guided_view_only_learns_strong_single_person_angles(self):
        def face(x, y=72):
            return np.array([0, 0, 120, 120, 40, 50, 80, 50, x, y, 45, 90, 75, 90, .95])
        engine = SimpleNamespace(model="sface", faces=lambda frame: frame,
                                 embed=lambda frame, f: self.person[0])
        trial = fl.AngleTrial(self.cfg, "Owner", engine)
        for i, frame in enumerate([[face(60)], [face(76)], [face(44)], [face(60,82)],
                                   [face(76), face(44)], [], [face(105)], [face(60, 90)]]):
            trial.assess(frame, i)
        self.assertEqual(trial.original, 1)
        self.assertEqual(trial.current, 4)
        self.assertEqual(trial.unclear, 2)
        self.assertEqual(trial.multiple, 1)
        self.assertEqual(trial.missing, 1)
        self.assertEqual(sum(map(len, trial.samples.values())), 3)
        engine.embed = lambda frame, f: self.strangers[0]
        trial.assess([face(76)], 20)
        self.assertEqual(trial.weak, 1)
        self.assertIsNone(fl.look(engine, trial.gallery, [face(76)], self.cfg)[1][0])
        self.assertEqual(sum(map(len, trial.samples.values())), 3)
        self.assertIsNone(fl.view_score(.54, "side_a", self.cfg))
        self.assertEqual(fl.view_score(.55, "side_a", self.cfg), .55)
        self.assertEqual(fl.face_view(face(98), self.cfg), "side_b")
        self.assertIsNone(fl.face_view(face(106), self.cfg))
        small = face(78)
        small[2] = 60
        self.assertIsNone(fl.face_view(small, self.cfg))
        profile = face(64)
        profile[4:8] = [56, 50, 64, 50]
        self.assertIsNone(fl.face_view(profile, self.cfg))
        self.assertIsNone(fl.view_score(float("nan"), "front", self.cfg))
        self.assertIsNone(fl.view_score(.55, "side_a", dict(self.cfg, match_threshold=.6)))
        self.assertEqual(fl.view_score(.40, "front", self.cfg), .40)
        self.assertEqual(fl.training_status(self.cfg)["angles"], 0)
        with patch.object(fl, "angles_paused", return_value=False), patch.object(fl, "CameraFeed") as feed:
            with self.assertRaises(SystemExit):
                fl.guided_angles(self.cfg, "Owner", False)
            feed.assert_not_called()

    def test_guided_preview_save_and_cancel_use_separate_paths(self):
        # No camera, no GUI and no external files. Run both UI entry points.
        clock = [0.]
        feed = SimpleNamespace(active=None)
        feed.request = lambda index: setattr(feed, "active", index)
        feed.snapshot = lambda: (np.zeros((4, 4, 3), np.uint8), clock[0], "live")
        face = np.array([0, 0, 120, 120, 40, 50, 80, 50, 76, 72, 45, 90, 75, 90, .95])
        rows = samples(0, 1, 12)
        engine = SimpleNamespace(model="sface", faces=lambda frame: [face],
                                 embed=lambda frame, f: rows[int(clock[0]) % len(rows)])
        def advance(_):
            clock[0] += .5
            return -1
        def invoke(save):
            args = SimpleNamespace(person="Owner", angles=True, add=save)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                fl.cmd_enroll(self.cfg, args)
            return json.loads(buf.getvalue())
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.multiple(fl, time=SimpleNamespace(monotonic=lambda: clock[0], time=lambda: clock[0]),
                                is_paused=lambda: True, angles_paused=lambda: True,
                                CameraFeed=lambda: feed, FaceEngine=lambda cfg: engine))
            stack.enter_context(patch.multiple(fl.cv2, namedWindow=lambda *a: None, setWindowProperty=lambda *a: None,
                                setMouseCallback=lambda name, callback: callback(fl.cv2.EVENT_LBUTTONUP),
                                getWindowProperty=lambda *a: 1, destroyAllWindows=lambda: None,
                                imshow=lambda *a: None, waitKey=advance))
            lock = stack.enter_context(patch.object(fl, "lock_workstation"))
            result = invoke(False)
            self.assertEqual(result["added"], 0)
            self.assertGreater(result["matched"], 0)
            self.assertEqual(result["original"], 0)
            self.assertFalse(os.path.exists(fl.angle_path("Owner", "sface")))
            with patch.object(fl.cv2, "waitKey", return_value=27), self.assertRaises(SystemExit):
                invoke(True)
            self.assertFalse(os.path.exists(fl.angle_path("Owner", "sface")))
            result = invoke(True)
            self.assertEqual(result["added"], 8)
            self.assertEqual(self.invoke("train")["angles"], 8)
            self.assertIsNone(feed.active)
            self.assertEqual(fl.person_crops("Owner"), [])
            lock.assert_not_called()

    def test_preview_application_and_reset(self):
        original = fl.Gallery(self.cfg)
        version = fl.data_version()
        result = self.invoke("train")
        self.assertNotIn("weights", result)
        self.assertTrue(result["eligible"], result)
        self.assertGreater(result["after"]["gap"], result["before"]["gap"])
        self.assertEqual(result["allowed"], 24)
        self.assertEqual(result["strangers"], 9)
        self.assertEqual(version, fl.data_version())
        self.assertFalse(os.path.exists(fl.TRAINING_FILE))
        self.invoke("apply-training", result["token"])
        self.assertNotEqual(version, fl.data_version())
        trained = fl.Gallery(self.cfg)
        self.assertTrue(fl.training_status(self.cfg)["active"])
        self.assertTrue(np.allclose(np.linalg.norm(trained.rows, axis=1), 1))
        self.assertLess(trained.score(self.strangers[0]), original.score(self.strangers[0]))
        self.assertAlmostEqual(trained.score(self.person[1]), 1, places=5)
        self.assertTrue(np.array_equal(self.person, fl.person_samples("Owner", "sface")))
        self.assertEqual(self.cfg, fl.load_config())
        self.invoke("reset-training")
        self.assertTrue(np.array_equal(original.rows, fl.Gallery(self.cfg).rows))
        self.assertFalse(fl.training_status(self.cfg)["saved"])

    def test_reject_stale_preview_and_ignore_stale_or_invalid_weights(self):
        token = self.invoke("train")["token"]
        for bad in [None, "bad", token + "0"]:
            with self.assertRaises(SystemExit):
                self.invoke("apply-training", bad)
        with self.assertRaises(SystemExit):
            self.invoke("train", model="other")
        self.invoke("apply-training", token)
        self.assertIsNone(fl.Gallery(dict(self.cfg, match_threshold=0.5)).weights)
        profile = fl.read_json(fl.TRAINING_FILE, {})
        for broken in [[1], [float("nan")] * 12, [99] * 12, None]:
            fl.write_json(fl.TRAINING_FILE, dict(profile, weights=broken))
            self.assertIsNone(fl.Gallery(self.cfg).weights)
        fl.write_json(fl.TRAINING_FILE, profile)
        fl.append_embeddings("Owner", "sface", samples(0, 1, 2))
        self.assertIsNone(fl.Gallery(self.cfg).weights)
        with self.assertRaises(SystemExit):
            self.invoke("apply-training", token)

    def test_not_enough_data_and_conflicting_labels(self):
        for rows in [self.person[:3], np.repeat(self.person[:1], 40, axis=0)]:
            with self.assertRaises(ValueError):
                metric.compare([metric.distinct(rows)], self.strangers, 0.3)
        for bad in [self.person[:3], self.strangers[:2], np.zeros((0, 0))]:
            with self.assertRaises(ValueError):
                metric.compare([self.person], bad, 0.3)
        for bad in [np.full((10, 4), np.nan), np.zeros((20, 12))]:
            with self.assertRaises(ValueError):
                metric.distinct(bad)

    def test_stranger_acceptance_blocks_application(self):
        np.save(fl.P("strangers", "sface.npy"), samples(0, 1, 9))
        result = self.invoke("train")
        self.assertGreater(result["after"]["accepted"], 0)
        self.assertFalse(result["eligible"])
        with self.assertRaises(SystemExit):
            self.invoke("apply-training", result["token"])
        self.assertFalse(os.path.exists(fl.TRAINING_FILE))

    def test_no_new_rejections_or_no_improvement(self):
        with patch.object(metric, "fit", return_value=np.ones(12)):
            _, report = metric.compare([self.person], self.strangers, 0.3)
            self.assertFalse(report["eligible"])
        with patch.object(metric, "fit", return_value=np.array([0.65] + [1.35] * 11)):
            _, report = metric.compare([self.person], self.strangers, 0.75)
            self.assertGreater(report["after"]["rejected"], report["before"]["rejected"])
            self.assertFalse(report["eligible"])

    def test_multi_person_and_fold_isolation(self):
        other = samples(1, 1, 12)
        with patch.object(metric, "fit", wraps=metric.fit) as fit:
            _, report = metric.compare([self.person, other], self.strangers, 0.3)
        self.assertEqual(report["allowed"], 36)
        self.assertEqual(fit.call_count, 4)
        for i in range(metric.FOLDS):
            groups, negatives = fit.call_args_list[i].args
            for full, trained in zip([self.person, other, self.strangers], [*groups, negatives]):
                held = np.array_split(full, metric.FOLDS)[i]
                self.assertFalse(set(map(tuple, held)) & set(map(tuple, trained)))
                self.assertEqual(len(full), len(trained) + len(held))


if __name__ == "__main__":
    unittest.main()
