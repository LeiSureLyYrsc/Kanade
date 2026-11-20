"""Negative-control helper. Never implements or substitutes a relay."""
def no_reply(s):
    try:
        data = s.recv(1024)
    except OSError:
        return
    assert not data, 'unexpected traffic after revoke'
