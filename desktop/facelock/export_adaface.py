"""One-off: official AdaFace IR-101 (WebFace12M) safetensors -> ONNX. Input: RGB, (x/255-0.5)/0.5, 1x3x112x112."""
import sys
import types

import torch
from safetensors.torch import load_file

src, out = sys.argv[1], sys.argv[2]
sys.modules["fvcore"] = types.ModuleType("fvcore")
sys.modules["fvcore.nn"] = types.SimpleNamespace(flop_count=None)
sys.path.insert(0, src + "/models/iresnet")
from model import IR_101  # noqa: E402

net = IR_101((112, 112), 512).eval()
sd = load_file(src + "/model.safetensors")
print("sample keys:", list(sd)[:3])
sd = {k.split("net.", 1)[1]: v for k, v in sd.items() if "net." in k}
missing, unexpected = net.load_state_dict(sd, strict=False)
print("missing", missing, "unexpected", unexpected)
assert not [m for m in missing if "num_batches_tracked" not in m] and not unexpected
x = torch.randn(1, 3, 112, 112)
with torch.no_grad():
    ref = net(x)
torch.onnx.export(net, x, out, input_names=["input"], output_names=["embedding"], opset_version=17, dynamo=False)

import cv2  # verify OpenCV runs the export and matches PyTorch
import numpy as np
cvnet = cv2.dnn.readNetFromONNX(out)
cvnet.setInput(x.numpy())
got = cvnet.forward()
cos = float((got.ravel() @ ref.numpy().ravel()) / np.linalg.norm(got) / np.linalg.norm(ref.numpy()))
print("opencv vs torch cosine:", cos)
assert cos > 0.999
