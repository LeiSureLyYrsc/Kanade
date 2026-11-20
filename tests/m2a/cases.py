"""Dispatch fixture actions; process roles never select an arbitrary target."""
from harness.clientops import client
from harness.driver import live
from harness.dut import serve
from harness.lab import conflict


def run(mode):
    if mode in ('reserve', 'host'):
        serve(mode)
    else:
        {'conflict': conflict, 'client': client, 'live': live}[mode]()
