from pathlib import Path
from typing import Set

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    ".svn",
    ".hg",
    ".idea",
    ".vscode",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "env",
    "build",
    "dist",
    ".next",
    ".nuxt",
    "vendor",
    "tests",
}

DEFAULT_IGNORED_EXTENSIONS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".mp4", ".mp3", ".wav",
    ".pyc", ".pyo", ".pyd", ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".class", ".jar",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".bz2",
    ".sqlite", ".sqlite3", ".db", ".lock", ".bak", ".toker.bak",
}

DEFAULT_ENTROPY_THRESHOLD: float = 4.8
MIN_SECRET_LENGTH: int = 14
MAX_FILE_SIZE_BYTES: int = 5 * 1024 * 1024


def load_ignore_patterns(root_dir: Path) -> Set[str]:
    patterns = set(DEFAULT_IGNORED_DIRS)
    tokerignore = root_dir / ".tokerignore"
    if tokerignore.is_file():
        try:
            with open(tokerignore, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        patterns.add(line)
        except Exception:
            pass
    return patterns
