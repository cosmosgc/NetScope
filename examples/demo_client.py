"""Cliente de demonstração fixo em loopback."""

import json
from urllib.request import Request, urlopen

for endpoint in ("/health", "/messages", "/images/sample.png", "/large"):
    with urlopen("http://127.0.0.1:5000" + endpoint, timeout=10) as response:
        print(endpoint, response.status, len(response.read()))

request = Request(
    "http://127.0.0.1:5000/messages",
    data=json.dumps({"message": "Mensagem sintética"}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urlopen(request, timeout=10) as response:
    print("POST /messages", response.status, response.read().decode())
