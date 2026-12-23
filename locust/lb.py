import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from locust import HttpUser, constant, task


class LbComponent(HttpUser):
    wait_time = constant(0)

    @task
    def hit(self):
        with self.client.get("/", catch_response=True) as response:
            body = response.content or b""
            if response.status_code != 200 or body not in {b"a", b"b"}:
                response.failure(f"балансировка: {response.status_code} {body!r}")
