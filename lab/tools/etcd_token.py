#!/usr/bin/python3
"""Print a token for the lab's key-value store: etcd_token.py ADDRESS CA USER.

The password comes from ETCD_PASSWORD. This is what a profile's
`[secrets.NAME] command = [...]` runs outside the sandbox: a login that
yields a token for the calls to come, as `gcloud auth print-access-token` or
`aws eks get-token` do.
"""
import http.client
import json
import os
import ssl
import sys

address, ca, user = sys.argv[1:4]
host, port = address.rsplit(":", 1)
connection = http.client.HTTPSConnection(host, int(port), timeout=10,
                                         context=ssl.create_default_context(cafile=ca))
connection.request("POST", "/v3/auth/authenticate", headers={"Content-Type": "application/json"},
                   body=json.dumps({"name": user, "password": os.environ["ETCD_PASSWORD"]}))
response = connection.getresponse()
answer = json.loads(response.read())
if response.status != 200:
    raise SystemExit(f"the store refused the login: {answer}")
print(answer["token"])
