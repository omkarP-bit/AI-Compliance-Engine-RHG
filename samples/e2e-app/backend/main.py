"""Backend fixture for the live ACE -> RHG end-to-end test.

The backend scanner extracts the framework, route, environment variable and
port from this file, and the compatibility gate compares every k8s mutation
against that profile. None of the securityContext/resource patches should
conflict with it.
"""

import os

from fastapi import FastAPI

app = FastAPI()

DATABASE_URL = os.environ["DATABASE_URL"]


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


# uvicorn main:app --host 0.0.0.0 --port 8080
