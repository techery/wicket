#!/usr/bin/python3
"""Print AWS keys kept in Vault, in the `credential_process` format:
vault_aws.py ADDRESS PATH.

The Vault token comes from VAULT_TOKEN. This is what a profile's
`[aws] command = [...]` runs outside the sandbox. `aws configure
export-credentials --format process` and SSO helpers print the same shape.
"""
import json
import os
import sys
import urllib.request

address, path = sys.argv[1:3]
request = urllib.request.Request(f"http://{address}/v1/{path}", headers={"X-Vault-Token": os.environ["VAULT_TOKEN"]})
with urllib.request.urlopen(request, timeout=10) as response:
    held = json.load(response)["data"]["data"]
print(json.dumps({"Version": 1, "AccessKeyId": held["aws_access_key"], "SecretAccessKey": held["aws_secret_key"]}))
