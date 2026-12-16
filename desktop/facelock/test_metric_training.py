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
