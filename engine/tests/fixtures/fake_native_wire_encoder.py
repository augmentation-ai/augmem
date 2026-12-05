#!/usr/bin/env python3
"""Deterministic ordered native encoder transport; NOT a real embedding model."""
import json,sys
for line in sys.stdin:
    request=json.loads(line)
    vector=[0.0]*768
    vector[1 if "zxqwobble" in request["text"].lower() else 0]=1.0
    print(json.dumps({"id":request["id"],"vec":vector,"tok":1,"at_cap":False}),flush=True)
