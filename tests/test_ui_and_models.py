"""Tests for RAPHAEL Workbench UI and local model discovery/switching."""
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from app.agent.agent import call_llm_messages
from app.main import app

client = TestClient(app)


def test_ui_root_serves_html():
    resp = client.get("/")
    assert resp.status_code == 200
    assert "RAPHAEL Security Workbench" in resp.text
    assert "modelSelect" in resp.text


def test_models_endpoint_lists_ollama_models():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "models": [
            {
                "name": "qwen3:4b-instruct",
                "size": 2497293803,
                "details": {"family": "qwen3", "parameter_size": "4.0B", "quantization_level": "Q4_K_M"},
            },
            {
                "name": "llama3.2:latest",
                "size": 2000000000,
                "details": {"family": "llama", "parameter_size": "3B", "quantization_level": "Q4_0"},
            },
        ]
    }
    with patch("app.main.requests.get", return_value=mock_resp):
        resp = client.get("/models")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ollama_status"] == "ready"
    assert data["count"] == 2
    assert [m["name"] for m in data["models"]] == ["qwen3:4b-instruct", "llama3.2:latest"]


def test_models_endpoint_degrades_safely_when_ollama_unreachable():
    with patch("app.main.requests.get", side_effect=ConnectionError("offline")):
        resp = client.get("/models")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ollama_status"] == "unreachable"
    assert data["count"] == 0
    assert data["models"] == []


def test_chat_passes_selected_model_and_rejects_invalid_model_name():
    # Invalid model name rejected with 422
    bad_resp = client.post("/chat", json={"message": "Hello", "model": "bad model; rm -rf"})
    assert bad_resp.status_code == 422

    # Valid model name forwarded from /chat to run_agent_loop
    with patch("app.main.run_agent_loop", return_value={"status": "success", "response": "Hi!", "decision": "ALLOW", "risk": 0, "tool_calls": []}) as loop_spy:
        ok_resp = client.post("/chat", json={"message": "Hello", "model": "llama3.2:latest", "correlation_id": "ui-m-1"})
    assert ok_resp.status_code == 200
    assert ok_resp.json()["status"] == "success"
    assert loop_spy.call_args.kwargs["model"] == "llama3.2:latest"

    # call_llm_messages forwards selected model to Ollama requests.post
    mock_post = MagicMock()
    mock_post.status_code = 200
    mock_post.json.return_value = {"message": {"content": '{"action": "final_answer", "response": "Hi!"}'}}
    with patch("app.agent.agent.requests.post", return_value=mock_post) as post_spy:
        out = call_llm_messages([{"role": "user", "content": "Hello"}], model="llama3.2:latest")
    assert "final_answer" in out
    assert post_spy.call_args.kwargs["json"]["model"] == "llama3.2:latest"
