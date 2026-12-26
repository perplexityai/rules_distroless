"""Wait until CI on main has passed for the exact commit of a release tag."""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

WORKFLOW = "ci.yaml"
TIMEOUT_SECONDS = 90 * 60
# `v1.2.3` releases the Bazel module, and `tool-v1.2.3` the binaries of distroless-tool.
TAG = re.compile(r"(tool-)?v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?")


def check_tag(tag):
    if not TAG.fullmatch(tag):
        raise ValueError(f"The tag {tag!r} is not like v1.2.3 or tool-v1.2.3")


def main_ci_passed(runs, repo, commit):
    """Return whether the newest CI run of the commit on main passed; raise if it failed."""
    matching = [run for run in runs
                if run["event"] == "push" and run["head_branch"] == "main"
                and run["head_sha"] == commit
                and run["head_repository"]["full_name"] == repo]
    if not matching:
        return False
    run = max(matching, key=lambda item: (item["run_number"], item["run_attempt"]))
    if run["status"] != "completed":
        return False
    if run["conclusion"] != "success":
        raise ValueError(f"CI on main ended with {run['conclusion']}: {run['html_url']}")
    print(f"CI on main passed: {run['html_url']}")
    return True


def fetch_runs(repo, commit):
    query = urllib.parse.urlencode(
        {"head_sha": commit, "event": "push", "branch": "main", "per_page": 100})
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/actions/workflows/{WORKFLOW}/runs?{query}",
        headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}",
                 "Accept": "application/vnd.github+json", "User-Agent": "release-gate"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)["workflow_runs"]


def rev_parse(revision):
    return subprocess.check_output(["git", "rev-parse", "--verify", revision], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-commit", help="only check that this commit is checked out")
    # The reusable release workflow adds these to its test command.
    parser.add_argument("--disk_cache", help=argparse.SUPPRESS)
    parser.add_argument("--repository_cache", help=argparse.SUPPRESS)
    args = parser.parse_args()

    commit = rev_parse("HEAD")
    if args.expected_commit is not None:
        if commit != args.expected_commit:
            raise ValueError(f"CI passed for {args.expected_commit!r}, but the tag is now at {commit}")
        return

    repo = os.environ["GITHUB_REPOSITORY"]
    tag = os.environ["RELEASE_TAG"]
    check_tag(tag)
    if rev_parse(f"refs/tags/{tag}^{{commit}}") != commit:
        raise ValueError(f"The checkout is not at the tag {tag}")
    if subprocess.run(["git", "merge-base", "--is-ancestor", commit, "origin/main"]).returncode:
        raise ValueError(f"The commit {commit} of the tag {tag} is not on main")

    deadline = time.monotonic() + TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            runs = fetch_runs(repo, commit)
        except OSError as error:
            print(f"GitHub request failed, retrying: {error}", flush=True)
        else:
            if main_ci_passed(runs, repo, commit):
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                    output.write(f"commit={commit}\n")
                return
            print(f"Waiting for CI on main at {commit}", flush=True)
        time.sleep(20)
    raise TimeoutError("CI on main is still missing or pending")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TimeoutError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
