"""Submit one isolated MLP fixture and verify the known artificial point."""
from pathlib import Path
from urllib.request import Request, urlopen
from xml.etree import ElementTree
import json

token = json.loads(Path("gmlc.json").read_text())["clients"][0]["bearer_token"]
target = "00101" + str(1).zfill(10)
data = (
    '<svc_init ver="3.5.0"><hdr ver="3.5.0"><client><id>fixture</id>'
    f'<pwd>{token}</pwd></client></hdr><slir ver="3.5.0"><msids>'
    f'<msid type="IMSI">{target}</msid></msids></slir></svc_init>'
).encode()
req = Request(
    "http://127.0.0.1:19210/mlp", method="POST", data=data,
    headers={"Authorization": "Bearer " + token, "Content-Type": "application/xml"},
)
with urlopen(req, timeout=37) as response:
    xml = ElementTree.fromstring(response.read(131072))
shape = xml.find("./slia/pos/pd/shape/CircularArea")
if shape is None:
    result = xml.find(".//result")
    raise SystemExit("MLP did not return a position; result " + str(result.get("resid") if result is not None else None))
if (xml.findtext("./slia/pos/msid"), shape.findtext("coord/X"), shape.findtext("coord/Y"), shape.findtext("radius")) != (
    target, "45 0 0.000N", "90 0 0.000W", "51"
):
    raise SystemExit("MLP synthetic target, coordinates or uncertainty mismatched")
print("Native GMLC MLP returned the fixture GNSS point and the expected 51 m uncertainty radius.")
