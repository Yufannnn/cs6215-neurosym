"""Public archived replies must support offline replay without replacing private files."""
import hashlib
import json

import pytest

from scripts.restore_public_cache import payload, restore


def call(key="a" * 64, **changes):
    return {"cache_key": key, "content": '{"decision":"retain"}', "served_model": "test-model",
            "fingerprint": "test-fingerprint", "prompt_tokens": 10, "completion_tokens": 4,
            "latency_s": 0.1, "finish_reason": "stop", **changes}


def archive(tmp_path, calls):
    root = tmp_path / "runs"
    path = root / "test" / "decisions_E.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"calls": calls}) + "\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("key", ["../escape", "a" * 63, "g" * 64])
def test_rejects_malformed_key_before_creating_output(tmp_path, key):
    output = tmp_path / "cache"
    with pytest.raises(ValueError, match="64 lowercase hexadecimal"):
        restore(archive(tmp_path, [call(key)]), output)
    assert not output.exists()


@pytest.mark.parametrize("change", [{"content": "different"}, {"completion_tokens": 5}])
def test_rejects_conflicting_published_calls_before_writing(tmp_path, change):
    output = tmp_path / "cache"
    with pytest.raises(ValueError, match="conflicting published"):
        restore(archive(tmp_path, [call(), call(**change)]), output)
    assert not output.exists()


def test_preserves_original_cache_and_rejects_conflict_atomically(tmp_path):
    output = tmp_path / "cache"
    output.mkdir()
    _, original = payload(call())
    original["request"] = {"archived": "extra fields must survive"}
    path = output / ("a" * 64 + ".json")
    path.write_text(json.dumps(original), encoding="utf-8")
    before = path.read_bytes()
    root = archive(tmp_path, [call(), call("b" * 64)])
    assert restore(root, output)["created"] == 1
    assert path.read_bytes() == before
    (root / "test/decisions_E.jsonl").write_text(json.dumps({"calls": [call("c" * 64), call(content="conflict")]}))
    with pytest.raises(ValueError, match="existing cache conflicts"):
        restore(root, output)
    assert path.read_bytes() == before
    assert not (output / ("c" * 64 + ".json")).exists()


def test_rejects_nonfinite_metadata_before_writing(tmp_path):
    output = tmp_path / "cache"
    with pytest.raises(ValueError, match="invalid latency_s"):
        restore(archive(tmp_path, [call(latency_s=float("nan"))]), output)
    assert not output.exists()


def test_roundtrip_through_actual_offline_client_including_repair(tmp_path, monkeypatch):
    from neurosym import llm
    messages = [{"role": "user", "content": "test"}]
    request = {"model": "test-model", "messages": messages, "temperature": 0.0, "max_tokens": 20}
    key = hashlib.sha256(json.dumps({"request": request, "replicate": 0, "version": "test"}, sort_keys=True).encode()).hexdigest()
    output = tmp_path / "cache"
    result = restore(archive(tmp_path, [call(key), call("b" * 64, content="repair reply", repair=True)]), output)
    assert result["created"] == 2
    monkeypatch.setattr(llm, "CACHE_DIR", output)
    monkeypatch.setattr(llm, "LOG_PATH", tmp_path / "calls.jsonl")
    def forbidden(*args, **kwargs):
        raise AssertionError("offline restoration/replay must not initialize an API client")
    monkeypatch.setattr(llm, "OpenAI", forbidden)
    client = llm.LLM(model="test-model", max_tokens=20, version="test", offline=True)
    reply = client.complete(messages)
    assert reply.cached and reply.content == call()["content"]
    assert reply.served_model == "test-model" and reply.fingerprint == "test-fingerprint"
    assert reply.prompt_tokens == 10 and reply.completion_tokens == 4 and reply.latency_s == 0.1
    assert reply.finish_reason == "stop" and reply.cache_key == key
    assert restore(tmp_path / "runs", output)["created"] == 0
    assert json.loads((output / (key + ".json")).read_text())["_offline_replay_only"] is True
