"""Client for a local Ollama server running Llama.

Only one call is used: POST /api/chat with a JSON schema, so the model must
answer in a fixed shape. The answer is data for the UI; nothing is ever
executed or decided from it.
"""

import json

import httpx

from app.config import settings


class OllamaError(RuntimeError):
    """Raised when Ollama is unreachable, too slow, or answers in the wrong shape."""


class OllamaFormatError(OllamaError):
    """The model answered, but not in the expected shape; asking again may help."""


class OllamaClient:
    """Sends chat requests to Ollama and returns the parsed JSON answer."""

    def __init__(self, base_url: str, model: str, timeout_seconds: float,
                 transport: httpx.BaseTransport | None = None) -> None:
        """`transport` is only passed by tests, to replace the network."""
        self.model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._http = httpx.Client(base_url=self._base_url, timeout=timeout_seconds, transport=transport)

    def chat_json(self, system: str, user: str, schema: dict) -> dict:
        """Ask the model and return its answer parsed as a JSON object."""
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema,  # Ollama constrains the output to this JSON schema
            "stream": False,
            "options": {"temperature": 0.2, "num_ctx": 4096},
            "keep_alive": "5m",  # unload after 5 idle minutes; RAM on the lab laptop is tight
        }
        try:
            response = self._http.post("/api/chat", json=body)
        except httpx.TimeoutException as exc:
            raise OllamaError(f"Llama did not answer within {self._timeout:.0f}s") from exc
        except httpx.TransportError as exc:
            raise OllamaError(f"Cannot reach Ollama at {self._base_url}: is it running?") from exc
        if response.status_code == 404:
            raise OllamaError(f"Ollama has no model {self.model}: run `ollama pull {self.model}`")
        if response.status_code != 200:
            raise OllamaError(f"Ollama answered HTTP {response.status_code}")
        try:
            answer = json.loads(response.json()["message"]["content"])
        except (ValueError, KeyError, TypeError) as exc:
            raise OllamaFormatError("Llama's answer was not valid JSON") from exc
        if not isinstance(answer, dict):
            raise OllamaFormatError("Llama's answer was not a JSON object")
        return answer


def client_from_settings() -> OllamaClient:
    """Build a client from the values in backend/.env."""
    return OllamaClient(settings.ollama_url, settings.ollama_model, settings.ollama_timeout_seconds)
