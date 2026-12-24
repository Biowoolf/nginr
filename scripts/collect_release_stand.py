#!/usr/bin/env python3
"""Скачать отчёт стенда и coverage.json для сборки GitHub Pages релиза.

Берёт успешный External stand того же коммита и coverage.json с живого сайта
или из последнего успешного Coverage. Секреты не печатает.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

API = "https://api.github.com"


class CollectError(RuntimeError):
    """Нельзя собрать входные файлы стенда для Pages."""


class _StripAuthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        redirected.headers.pop("Authorization", None)
        redirected.headers.pop("authorization", None)
        return redirected


_OPENER = urllib.request.build_opener(_StripAuthRedirect)


def github_request(url: str, token: str) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "nginr-release-pages",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with _OPENER.open(request, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as err:
        raise CollectError(f"GitHub API {err.code} для {url}") from err
    except urllib.error.URLError as err:
        raise CollectError(f"GitHub API недоступен: {err.reason}") from err


def github_json(url: str, token: str) -> object:
    return json.loads(github_request(url, token).decode("utf-8"))


def workflow_runs(repo: str, workflow: str, token: str, sha: str | None = None) -> list[dict[str, object]]:
    query = "per_page=20"
    if sha:
        query += f"&head_sha={sha}"
    payload = github_json(f"{API}/repos/{repo}/actions/workflows/{workflow}/runs?{query}", token)
    if not isinstance(payload, dict):
        return []
    runs = payload.get("workflow_runs") or []
    return [run for run in runs if isinstance(run, dict)]


def wait_for_success(
    repo: str,
    workflow: str,
    token: str,
    sha: str,
    timeout_s: int,
) -> dict[str, object]:
    deadline = time.time() + timeout_s
    last = "прогон ещё не появился"
    while time.time() < deadline:
        runs = workflow_runs(repo, workflow, token, sha)
        if runs:
            run = runs[0]
            status = str(run.get("status") or "")
            conclusion = str(run.get("conclusion") or "")
            last = f"{status}/{conclusion or '-'}"
            if status == "completed" and conclusion == "success":
                return run
            if status == "completed":
                raise CollectError(f"{workflow} для {sha[:7]} завершился: {conclusion}")
        time.sleep(15)
    raise CollectError(f"{workflow} для {sha[:7]} не успел завершиться: {last}")


def latest_success(repo: str, workflow: str, token: str, sha: str | None = None) -> dict[str, object] | None:
    for run in workflow_runs(repo, workflow, token, sha):
        if run.get("status") == "completed" and run.get("conclusion") == "success":
            return run
    return None


def run_artifacts(repo: str, run_id: int, token: str) -> list[dict[str, object]]:
    payload = github_json(f"{API}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100", token)
    if not isinstance(payload, dict):
        return []
    artifacts = payload.get("artifacts") or []
    return [item for item in artifacts if isinstance(item, dict)]


def download_artifact_zip(url: str, token: str) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(github_request(url, token)))


def extract_named_file(archive: zipfile.ZipFile, filename: str, dest: Path) -> Path:
    matches = [name for name in archive.namelist() if Path(name).name == filename and not name.endswith("/")]
    if not matches:
        raise CollectError(f"в артефакте нет {filename}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(archive.read(matches[0]))
    return dest


def download_run_file(
    repo: str,
    run: dict[str, object],
    token: str,
    prefix: str,
    filename: str,
    dest: Path,
) -> Path:
    run_id = int(run["id"])
    for artifact in run_artifacts(repo, run_id, token):
        name = str(artifact.get("name") or "")
        url = str(artifact.get("archive_download_url") or "")
        if not name.startswith(prefix) or not url or artifact.get("expired"):
            continue
        with download_artifact_zip(url, token) as archive:
            return extract_named_file(archive, filename, dest)
    raise CollectError(f"у прогона {run_id} нет артефакта {prefix}*")


def resolve_coverage(live: Path | None, repo: str, token: str, sha: str, dest: Path) -> Path:
    if live is not None:
        candidate = live / "coverage.json"
        if candidate.is_file():
            dest.write_bytes(candidate.read_bytes())
            return dest
    run = latest_success(repo, "coverage.yml", token, sha) or latest_success(
        repo, "coverage.yml", token
    )
    if run is None:
        raise CollectError("нет coverage.json ни на Pages, ни в Coverage")
    return download_run_file(repo, run, token, "coverage-", "coverage.json", dest)


def resolve_report(
    live: Path | None,
    repo: str,
    token: str,
    sha: str,
    dest: Path,
    require_run: bool,
    timeout_s: int,
) -> Path:
    if require_run:
        run = wait_for_success(repo, "external-stand.yml", token, sha, timeout_s)
        return download_run_file(repo, run, token, "external-stand-", "history.json", dest)
    run = latest_success(repo, "external-stand.yml", token, sha)
    if run is not None:
        return download_run_file(repo, run, token, "external-stand-", "history.json", dest)
    if live is not None:
        candidate = live / "bench" / "latest.json"
        if candidate.is_file():
            dest.write_bytes(candidate.read_bytes())
            return dest
    raise CollectError("нет отчёта стенда для Pages")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--require-stand-run", action="store_true")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    repo = os.environ.get("GITHUB_REPOSITORY") or ""
    sha = os.environ.get("GITHUB_SHA") or ""
    if not token or not repo or not sha:
        print("нужны GH_TOKEN, GITHUB_REPOSITORY и GITHUB_SHA", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    try:
        coverage = resolve_coverage(args.live, repo, token, sha, args.out / "coverage.json")
        report = resolve_report(
            args.live,
            repo,
            token,
            sha,
            args.out / "history.json",
            args.require_stand_run,
            args.timeout,
        )
    except CollectError as err:
        print(err, file=sys.stderr)
        return 2
    print(coverage)
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
