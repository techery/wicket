#!/usr/bin/python3
"""Print one field of a Vault key-value secret: vault_read.py ADDRESS PATH FIELD.

The Vault token comes from VAULT_TOKEN. This is what a profile's
`[secrets.NAME] command = [...]` runs outside the sandbox; the `vault` CLI,
`op read` or a cloud token command fit the same slot.
"""
import json
import os
import sys
import urllib.request

address, path, field = sys.argv[1:4]
request = urllib.request.Request(f"http://{address}/v1/{path}", headers={"X-Vault-Token": os.environ["VAULT_TOKEN"]})
with urllib.request.urlopen(request, timeout=10) as response:
    print(json.load(response)["data"]["data"][field])
