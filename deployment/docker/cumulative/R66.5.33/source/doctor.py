import json, os, signal, sys
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
print(json.dumps({"uid": os.getuid(), "production": "BLOCKED/NO-GO"}))
sys.exit(2)
