"""Guest entry. Requires the replay harness's isolated mount/net/PID namespaces."""
import os
from pathlib import Path

if __name__ == '__main__':
    fixture = Path(__file__).with_name('kernel_path.sh')
    os.execl('/bin/sh', 'sh', str(fixture))
