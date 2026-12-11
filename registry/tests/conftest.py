import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)                              # package `kanaloa` (the service)
sys.path.insert(0, os.path.join(ROOT, "client"))      # single-file client library
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
