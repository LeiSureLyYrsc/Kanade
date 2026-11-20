"""Guest-only socket probe used by the fixed-path shell experiment."""
import sys
from cases import run

if __name__ == '__main__':
    mode, = sys.argv[1:]
    run(mode)
