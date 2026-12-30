"""Servidor de dados sintéticos: somente loopback, sem modo debug."""

from io import BytesIO

from flask import Flask, Response, jsonify, request
from PIL import Image, ImageDraw

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


@app.get("/health")
def health():
    return jsonify(status="ok", service="NetScope demo")


@app.route("/messages", methods=["GET", "POST"])
def messages():
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        return jsonify(message=str(payload.get("message", "Teste"))[:1000], type="synthetic"), 201
    return jsonify(
        messages=[
            {"text": "Olá, laboratório!", "type": "synthetic"},
            {"text": "Resposta fictícia", "token": "SYNTHETIC-TOKEN"},
        ]
    )


@app.get("/images/sample.png")
def image():
    buffer = BytesIO()
    picture = Image.new("RGB", (240, 160), "#142536")
    draw = ImageDraw.Draw(picture)
    draw.rectangle((25, 25, 110, 135), fill="#62d6cb")
    draw.ellipse((130, 45, 220, 135), fill="#f5bc62")
    picture.save(buffer, "PNG")
    return Response(buffer.getvalue(), mimetype="image/png")


@app.get("/large")
def large():
    return Response("SYNTHETIC\n" * 200_000, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
