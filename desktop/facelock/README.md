# FaceLock

Locks Windows (same as Win+L) when the webcam sees a face that isn't the enrolled owner.
Runs locally with OpenCV: **YuNet** for face detection and **SFace** for face recognition.
It needs no cloud service and no admin rights.

## How it works
- The monitor samples frames and checks faces every 0.3 seconds by default.
- Each face that is large enough (≥ `min_face_width` px, so people far away are ignored) is compared with the enrolled samples using cosine similarity.
- If an unknown face appears in `strikes_to_lock` consecutive checks, the PC locks.
- **Passive tracking.** Only a recognised face can start or renew a track. A brief turn can be tolerated for up to `track_timeout_sec`. A clear mismatch counts even at the same position.
- **Any other face is a newcomer.** A clearly unknown face locks after `strikes_to_lock` checks. A newcomer whose face can't be checked (covered, turned) locks after `unclear_strikes_to_lock` checks (about 3 s).
- While the session is locked or the monitor is paused, the camera is released so Windows Hello, Teams and other apps can use it.

## Testing and training at different head angles

In **Local training**, pause FaceLock, select an enrolled person and choose **Test angles**.
Click the preview to begin a 28-second test. The camera closes when the test ends. Esc cancels it.
The test compares the original frontal rule with the current rule on the same live frames.
It simulates repeated typing checks without listening for keyboard input or requesting a lock.
The preview saves no images or samples and never resumes the monitor.

Front-facing views use the configured cutoff. A moderate turn or tilt must score at least
the greater of 0.55 and the active model cutoff. The angle check requires a sufficiently
large face and usable landmarks. Weak angled matches and extreme views remain unverified.
The typing rule still requires a new frame and a match for every visible face.

Choose **Add angles for training** for a separate, opt-in capture. Only one person may be
visible. Each saved angle must match that person's original enrollment at 0.55 or higher
and meet the active cutoff. Capture keeps at most eight samples per direction per run.
FaceLock stores numerical face vectors in `people/<person>/angles/<model>.npy`.
Keep these local biometric files private. No photos are saved by this option.
The vectors are positive examples for **Train and compare**. They never enter the live
allowlist. The comparison holds out a block of angles per fold and reports angle rejections
separately against the original enrollment templates. A newly rejected previously accepted
angle blocks application. Apply weights separately only after reviewing the comparison.

## Local training

Open **Advanced → FaceLock → Local training**. Version 9 adds optional training for the
active recognition model. FaceLock keeps the original SFace or custom ONNX network and the
enrollment samples intact. The comparison uses saved embeddings on this device. It does
not open the camera, upload data, or change any lock settings.

1. Use **Allowed people → Add samples** with different lighting, glasses and natural head
   angles. Each person needs at least 10 distinct embeddings for the active model.
2. In **Review locks**, label only clear faces you are sure about. A lock marked **A stranger**
   contributes a negative example if it has an embedding for this model. Training needs at
   least three distinct negative examples. Camera failures, typing timeouts, unverified
   faces and unreviewed locks never supply negative examples.
3. Choose **Train and compare**. Review the counts of rejected enrolled samples and accepted
   stranger samples at the current cutoff. These counts refer to samples, not distinct people.
   The score gap is the lowest genuine score minus the highest stranger score.
4. **Apply trained weights** is a separate action. **Restore original model** removes the
   local weights. The monitor reloads both changes. Training never resumes a paused monitor.

The training step learns bounded per-coordinate weights for cosine similarity with a smooth
triplet loss. Each anchor uses its least similar same-person training sample and the most
similar reviewed stranger. Other allowed people never serve as strangers. Three contiguous
folds hold out a block of each person's samples and of the stranger samples in turn.
Held-out genuine samples are scored against the same person's remaining templates. Stranger
samples are scored against all enrolled templates. Repeated frames from one session and
multiple events from the same person can correlate across folds. A small or biased set of
reviewed locks cannot establish real-world accuracy. Use varied samples from separate sessions.

Application requires fewer errors or a score gap improvement over 0.001, no newly rejected
enrolled samples and no accepted strangers in validation or the final fit. Applying recomputes
the result and checks that the preview still matches the inputs. Only the active profile is
stored in `training.json`. Treat it as sensitive local data. If the model, cutoff, labels or
samples no longer match, the original matcher is used. Camera availability and face pose are
checked separately, so training cannot fix missing frames or a covered face.

Run `python test_metric_training.py` and `python test_facelock.py` from this folder for
tests with synthetic embeddings and a simulated monitor.

## Require allowed faces when typing (Windows)

In **Advanced → FaceLock → Detection rules**, enable **Require allowed faces when typing** and save.
The rule starts off for new and existing installations. If the running monitor needs to load the
updated code, the button reads **Save and restart FaceLock**. Verify that the page reports
**Keyboard verification active**.

Keyboard activity starts a one-second check. Immediately after a confirmed Windows unlock,
a keypress while the camera is starting stays pending for up to 8 seconds from camera start.
The one-second check starts as soon as the first frame arrives, even if it is dark, or the
camera reports an error. The first frame can satisfy the pending check. If the camera never
responds, the pending check expires at the 8-second limit, even with camera-loss locking off.
Starting the monitor, changing cameras or resuming after a pause gives no extra typing time.

A new frame must show at least one face, and every
detected face must match an allowed person. This includes distant faces. Position tracking and a previous
match cannot satisfy this check. More typing does not extend the
deadline. Missing video, a covered camera or an unverified person can result in a Windows lock.
The monitor only uses the keyboard activity signal. It never reads the key code or stores typed text.
Keyboard verification locks are listed separately without face photos or embeddings.

The check reacts after input. The first key can reach an application. Manual and automatic pauses suspend
this rule. Enable the separate camera-loss rule to cover periods with no typing. Recognition can miss
faces or reject an allowed person, for example when looking down or in poor lighting.

## Emergency path
FaceLock only **locks** the PC. Your normal PIN, password or Windows Hello sign-in always unlocks it.
The safeguards below stop a *lock loop* (FaceLock repeatedly mistaking you for a stranger):

| Layer | What it does |
|---|---|
| **Fast lock** | It checks every `check_interval_sec` (0.3 s) and locks after `strikes_to_lock` (2) stranger sightings in a row, so in about 1 s |
| **Pause all FaceLock rules after repeated unlocks** | By default, two successful unlocks within 10 minutes after FaceLock locks the device pause all its checks for 10 minutes. Password, PIN and Windows Hello unlocks all count. |
| **Camera-loss protection** | Turn on **Lock if the camera goes offline** to require usable video while FaceLock is watching. Five seconds without usable video triggers a camera-loss lock by default. |
| **Grace period** | Passive face checks wait `unlock_grace_sec` (3 s) after each sign-in so the fading lock screen isn't misread. |
| **Ctrl+Alt+Shift+P** | Pauses or resumes from anywhere, with a pop-up confirming it. The pause survives reboots. |
| **Desktop: "FaceLock Emergency Stop"** | Ends the monitor and disables the login task. Turn it back on with `install.ps1`. |
| **Last resort** | Sign in, then run `schtasks /Change /TN FaceLock /DISABLE`, or delete the `FaceLock` task in Task Scheduler. Safe Mode doesn't start it either. |

## Files
| File | Purpose |
|---|---|
| `facelock.py` | The program (commands below) |
| `config.json` | Tuning: camera index, threshold, min face size, strikes, interval |
| `install.ps1` | Installs packages and models, registers the login task, starts it |
| `emergency-stop.cmd` | Kills the monitor and disables the login task (also on the desktop) |
| `uninstall.ps1` | Removes the login task and stops the monitor (`-RemoveFaceData` also deletes `owner.npy`) |
| `owner.npy` | Your face embeddings (numbers, not photos). Git-ignored. |
| `facelock.log` | One line per lock event and errors |

## Commands
```powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
& $py facelock.py cameras            # list camera indexes
& $py facelock.py enroll --camera 0  # (re)capture your face (replaces samples)
& $py facelock.py enroll --add       # add samples, e.g. in different lighting or with glasses
& $py facelock.py test               # live preview with scores, never locks
& $py facelock.py pause              # e.g. before a video call
& $py facelock.py resume
```

## Setup on a new machine
1. `winget install Python.Python.3.12 --scope user`
2. `powershell -ExecutionPolicy Bypass -File install.ps1` (downloads the models)
3. `facelock.py enroll`, then `install.ps1` again to register the login task

## Tuning (`config.json`)
- **Locks you out by mistake:** lower `match_threshold` (e.g. 0.30), or re-enroll in your usual lighting.
- **Misses other people:** raise `match_threshold` (e.g. 0.42).
- **Passers-by trigger it:** raise `min_face_width`.
- **Newcomers with a covered or turned face lock too slowly or too fast:** change `unclear_strikes_to_lock`.
- **Faces count as unclear too often:** only faces looking roughly at the camera are scored (`max_yaw`, `pitch_range`). `test` shows `y` (yaw) and `p` (pitch) for each face.

In EncShield, open **Advanced → FaceLock → Detection rules**. Set the consecutive checks for a clearly unknown face and for a face that remains unrecognized. The second rule also catches faces that are turned or partly covered. You can turn either rule off. Match cutoff applies to the recognition model in use. Minimum face width and check interval apply to both face rules.

The unlock counter includes locks caused by any combination of face detection, camera loss and keyboard
verification. Each confirmed FaceLock lock counts once when the system reports a successful unlock.
Manual Windows locks and failed sign-ins do not count. The counter resets when the pause begins.
Both automatic and manual pauses release the camera and stop keyboard monitoring. After the automatic
pause, enabled rules resume with a fresh camera timeout. Manual pause stays in effect until you resume.

When the camera starts, FaceLock allows up to 8 seconds for the first frame, or the configured timeout
if longer. The first frame (even a dark one) or an open/read failure ends this allowance. The ordinary
timeout runs from camera start or the last usable frame. Dark, nearly uniform and exactly repeated frames
do not refresh it. On Windows, the monitor runs capture in a separate process. If the driver
stalls it can stop that process and reopen the same camera. Retries do not restart the allowance.
While locked or automatically paused, the helper can preload its libraries without opening the
device. A manual pause releases the helper too.

**Review locks** shows the reason for new camera and keyboard locks. Neither type supplies
a face sample. Marking a clear face as an allowed person can add a sample from the stored photo
or embedding. Marking an unclear face records the correction for review only. For more examples
of the owner, choose **Allowed people → Add samples** in suitable lighting.

Run `python test_facelock.py`, `python test_camera_recovery.py` and `python test_metric_training.py`
for offline tests with simulated inputs. These tests do not access the webcam or lock the session.

The running monitor reloads saved rules automatically. Use **Update FaceLock** from EncShield when your installed monitor predates the rule editor.

## Limits
This is a convenience safeguard, not a security boundary. It also works well alongside Windows'
*Settings → Privacy & security → Presence sensing → lock when I leave*.

## Comparing models (AdaFace)
`compare_models.py` puts SFace (current) and AdaFace IR-101 side by side on your own webcam. It enrolls you in memory, lets you label frames (`1` = only you, `2` = only other people), and reports how well each model separates the two. Nothing is saved.

AdaFace's official weights ([minchul/cvlface_adaface_ir101_webface12m](https://huggingface.co/minchul/cvlface_adaface_ir101_webface12m)) are PyTorch-only. Export them to ONNX once in a throwaway environment, so FaceLock itself still needs only OpenCV:
```powershell
python -m venv $env:TEMP\adavenv
& $env:TEMP\adavenv\Scripts\python -m pip install huggingface_hub safetensors onnx opencv-python numpy
& $env:TEMP\adavenv\Scripts\python -m pip install torch --index-url https://download.pytorch.org/whl/cpu
& $env:TEMP\adavenv\Scripts\python -c "from huggingface_hub import snapshot_download as d; d('minchul/cvlface_adaface_ir101_webface12m', local_dir=r'$env:TEMP\ada_dl')"
& $env:TEMP\adavenv\Scripts\python -I export_adaface.py $env:TEMP\ada_dl models\adaface_ir101_webface12m.onnx
python facelock.py pause     # the monitor holds the camera otherwise
python compare_models.py
python facelock.py resume
```
Licence: the weights carry the terms of the WebFace12M training data (non-commercial research). Check with IT/legal before using them for anything beyond testing.

## EncShield (version 2)

EncShield's **FaceLock** page (Advanced) drives this program: reviewing locks, allowed people, your own models and settings.
Version 2 keeps one folder per allowed person under `people/` (version 1's `owner.npy` is adopted as the person `Owner`),
one record per lock under `events/` (with a face photo for `photo_days`, 7 by default, if `keep_lock_photos` is on),
and the embeddings of faces you marked as strangers under `strangers/`. Run `python facelock.py -h` for the commands,
and `python test_facelock.py` for the self-check (no camera needed).
