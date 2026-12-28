import json

import requests
import yaml
from acme_token_svc import verify


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def check_health(url: str) -> dict:
    verify("token")
    return json.loads(requests.get(url, timeout=5).text)
