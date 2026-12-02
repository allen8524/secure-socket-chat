import pytest

from secure_chat.client import ChatClient


def test_receive_loop_clears_connection_state_after_clean_eof():
    class ClosedChannel:
        def recv(self):
            return None, b""

    client = ChatClient(username="test-user")
    client._channel = ClosedChannel()
    client._running.set()

    client._receive_loop()

    assert not client.connected
    header, payload = client.inbox.get_nowait()
    assert header["type"] == "system"
    assert payload == b""


def test_receive_loop_clears_connection_state_when_internal_error_escapes():
    class FailedChannel:
        def recv(self):
            raise RuntimeError("unexpected internal failure")

    client = ChatClient(username="test-user")
    client._channel = FailedChannel()
    client._running.set()

    with pytest.raises(RuntimeError, match="unexpected internal failure"):
        client._receive_loop()

    assert not client.connected
    assert client.inbox.empty()
