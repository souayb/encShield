# FaceLock

Locks Windows (same as Win+L) when the webcam sees a face that isn't the enrolled owner.
Runs locally with OpenCV: **YuNet** for face detection and **SFace** for face recognition.
It needs no cloud service and no admin rights.

## How it works
- About once per second, it grabs a frame and finds the faces in it.
- Each face that is large enough (≥ `min_face_width` px, so people far away are ignored) is compared with the enrolled samples using cosine similarity.
- If an unknown face appears in `strikes_to_lock` consecutive checks, the PC locks.
- **Your face is followed.** Once you're recognised, or right after you sign in, FaceLock tracks your face by its position. Covering it with a hand or turning away doesn't lock, as long as it stays in view (gaps up to `track_timeout_sec`).
- **Any other face is a newcomer.** A clearly unknown face locks after `strikes_to_lock` checks. A newcomer whose face can't be checked (covered, turned) locks after `unclear_strikes_to_lock` checks (about 3 s).
- While the session is locked or the monitor is paused, the camera is released so Windows Hello, Teams and other apps can use it.

## Emergency path
FaceLock only **locks** the PC. Your normal PIN, password or Windows Hello sign-in always unlocks it.
The safeguards below stop a *lock loop* (FaceLock repeatedly mistaking you for a stranger):

| Layer | What it does |
|---|---|
| **Fast lock** | It checks every `check_interval_sec` (0.3 s) and locks after `strikes_to_lock` (2) stranger sightings in a row, so in about 1 s |
| **Pause face checks after unlocks** | By default, two confirmed system unlocks after face-detection locks within 10 minutes pause the face rules for 10 minutes. The system reports an unlock for password, PIN, and supported biometric sign-ins. |
| **Camera-loss protection** | Turn on **Lock if the camera goes offline** to require usable video whenever FaceLock is running and the session is unlocked. Five seconds without usable video triggers a camera-loss lock by default. Camera-loss protection stays active during a face-check pause. |
| **Grace period** | Waits `unlock_grace_sec` (3 s) after each sign-in so the fading lock screen isn't misread |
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

Manual pause releases the camera and suspends the automatic rules. In an unlocked session, camera-loss
protection takes priority over a temporary face-check pause. A camera-loss lock appears in the recent lock
history, and unlocking after one does not count toward another face-check pause. A closed shutter that
produces a nearly black frame can trigger protection. Set a longer timeout if the camera takes time to start.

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
