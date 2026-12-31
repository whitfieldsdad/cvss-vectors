import os
import subprocess


def git_clone_or_pull(url: str, output_dir: str) -> bool:
    if os.path.exists(output_dir):
        cmd = ["git", "-C", output_dir, "pull"]
    else:
        cmd = ["git", "clone", url, output_dir, "--depth=1"]

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.returncode == 0
