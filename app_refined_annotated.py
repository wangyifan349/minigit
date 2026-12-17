import base64
import hashlib
import hmac
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unicodedata
from pathlib import Path
from urllib.parse import quote
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from starlette.middleware.sessions import SessionMiddleware

# SQLite stores users, tokens, and repository metadata; Git stores repository objects separately.
DATA_DIRECTORY = Path(os.getenv("MINIGIT_DATA", "data")).resolve()
REPOSITORY_DIRECTORY = DATA_DIRECTORY / "repositories"
DATABASE_PATH = DATA_DIRECTORY / "minigit.sqlite3"
# Session cookies are signed with a random process-local key and expire after 24 hours.
# Restarting the server changes this key, so existing browser sessions will no longer validate.
SESSION_SECRET = secrets.token_bytes(32)
SESSION_MAX_AGE = 24 * 60 * 60
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
app = FastAPI(title="MiniGit", description="Minimal self-hosted Git service")
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    session_cookie="minigit_session",
    max_age=SESSION_MAX_AGE,
    same_site="lax",
    https_only=False,
)


# Open a SQLite connection with named-column rows and foreign-key checks enabled.
def connect():
    DATA_DIRECTORY.mkdir(parents=True, exist_ok=True)
    database = sqlite3.connect(DATABASE_PATH)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys=ON")
    return database


# Create the database schema and bare-repository storage during application startup.
@app.on_event("startup")
def startup():
    with connect() as database:
        database.executescript(
            """CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE COLLATE NOCASE NOT NULL,password_hash TEXT NOT NULL,created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,name TEXT NOT NULL,token_hash TEXT UNIQUE NOT NULL,created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS repos(id INTEGER PRIMARY KEY,owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,name TEXT NOT NULL COLLATE NOCASE,description TEXT NOT NULL DEFAULT '',private INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL,UNIQUE(owner_id,name));"""
        )
    REPOSITORY_DIRECTORY.mkdir(parents=True, exist_ok=True)


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


# Store the authenticated user ID in Starlette session data.
def set_session(request, user_id):
    request.session.clear()
    request.session["user_id"] = user_id


def session_user(request):
    try:
        user_id = request.session.get("user_id")
        if user_id is None:
            return None
        with connect() as database:
            return database.execute(
                "SELECT * FROM users WHERE id=?", (int(user_id),)
            ).fetchone()
    except (AttributeError, TypeError, ValueError):
        return None


# API tokens support Git/API clients; browser requests can instead use the signed session cookie.
def user_for(request):
    authorization_header = request.headers.get("authorization", "")
    access_token = None
    basic_username = None
    if authorization_header.lower().startswith("bearer "):
        access_token = authorization_header[7:].strip()
    elif authorization_header.lower().startswith("basic "):
        try:
            basic_username, access_token = (
                base64.b64decode(authorization_header[6:]).decode().split(":", 1)
            )
        except (ValueError, UnicodeError):
            pass
    if access_token:
        with connect() as database:
            user = database.execute(
                "SELECT users.* FROM users JOIN tokens ON users.id=tokens.user_id WHERE tokens.token_hash=?",
                (hashlib.sha256(access_token.encode()).hexdigest(),),
            ).fetchone()
        if user and (
            not basic_username or user["username"].lower() == basic_username.lower()
        ):
            return user
    return session_user(request)


def require(request):
    user = user_for(request)
    if not user:
        raise HTTPException(401, "Sign in or provide an access token")
    return user


# Repository names accept Unicode letters and numbers, unlike the narrower username rule.
def valid_name(name):
    valid_characters = all(
        unicodedata.category(character)[0] in {"L", "N", "M"}
        or character in "._-"
        for character in name
    )
    starts_with_letter_or_number = bool(name) and unicodedata.category(name[0])[0] in {"L", "N"}
    if (
        not 1 <= len(name) <= 40
        or not starts_with_letter_or_number
        or not valid_characters
        or name in (".", "..")
    ):
        raise HTTPException(
            422,
            "Use 1-40 Unicode letters or numbers, with dots, dashes, and underscores allowed after the first character",
        )
    return name


def valid_username(username):
    if not USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(
            422,
            "Usernames must start with a letter or number and use letters, numbers, dots, dashes, or underscores",
        )
    return username


async def body(request):
    try:
        payload = await request.json()
        if isinstance(payload, dict):
            return payload
    except ValueError:
        pass
    raise HTTPException(400, "Expected a JSON object")


# Resolve a repository using its owner name and repository name.
def find_repo(owner, name):
    with connect() as database:
        return database.execute(
            "SELECT repos.*,users.username FROM repos JOIN users ON users.id=repos.owner_id WHERE users.username=? COLLATE NOCASE AND repos.name=? COLLATE NOCASE",
            (owner, name),
        ).fetchone()


# Registration creates the account and signs it in immediately.
@app.post("/api/register", status_code=201)
async def register(request: Request, response: Response):
    payload = await body(request)
    username = valid_username(str(payload.get("username", "")))
    password = str(payload.get("password", ""))
    with connect() as database:
        try:
            cursor = database.execute(
                "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                (username, hash_password(password), int(time.time())),
            )
            database.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Username already taken")
    set_session(request, cursor.lastrowid)
    return {"id": cursor.lastrowid, "username": username}


@app.post("/api/login")
async def login(request: Request, response: Response):
    payload = await body(request)
    with connect() as database:
        user = database.execute(
            "SELECT * FROM users WHERE username=? COLLATE NOCASE",
            (str(payload.get("username", "")),),
        ).fetchone()
    is_valid = bool(
        user
        and hmac.compare_digest(
            hash_password(str(payload.get("password", ""))),
            user["password_hash"],
        )
    )
    if not is_valid:
        raise HTTPException(401, "Incorrect username or password")
    set_session(request, user["id"])
    return {"id": user["id"], "username": user["username"]}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    request.session.clear()
    response.delete_cookie("minigit_session")
    return {"ok": True}


@app.get("/api/me")
def me(request: Request):
    user = require(request)
    return {"id": user["id"], "username": user["username"]}


@app.get("/api/tokens")
def tokens(request: Request):
    user = require(request)
    with connect() as database:
        return [
            dict(token)
            for token in database.execute(
                "SELECT id,name,created_at FROM tokens WHERE user_id=? ORDER BY id DESC",
                (user["id"],),
            )
        ]


# The plaintext token is returned once; only its hash is persisted in SQLite.
@app.post("/api/tokens", status_code=201)
async def new_token(request: Request):
    user = require(request)
    token_name = str((await body(request)).get("name", "")).strip()[:80]
    if not token_name:
        raise HTTPException(422, "Token name is required")
    token_value = "mg_" + secrets.token_urlsafe(32)
    with connect() as database:
        cursor = database.execute(
            "INSERT INTO tokens(user_id,name,token_hash,created_at) VALUES(?,?,?,?)",
            (
                user["id"],
                token_name,
                hashlib.sha256(token_value.encode()).hexdigest(),
                int(time.time()),
            ),
        )
        database.commit()
    return {
        "id": cursor.lastrowid,
        "name": token_name,
        "token": token_value,
        "warning": "Copy now; shown only once",
    }


@app.delete("/api/tokens/{token_id}")
def revoke(token_id: int, request: Request):
    user = require(request)
    with connect() as database:
        database.execute(
            "DELETE FROM tokens WHERE id=? AND user_id=?", (token_id, user["id"])
        )
        database.commit()
    return {"ok": True}


@app.get("/api/repos")
def repos(request: Request):
    user = user_for(request)
    with connect() as database:
        rows = database.execute(
            "SELECT repos.*,users.username FROM repos JOIN users ON users.id=repos.owner_id WHERE repos.private=0 OR repos.owner_id=? ORDER BY repos.id DESC",
            (user["id"] if user else -1,),
        )
        return [
            {
                "owner": repository["username"],
                "name": repository["name"],
                "description": repository["description"],
                "private": bool(repository["private"]),
                "clone_url": f"/{quote(repository['username'])}/{quote(repository['name'])}.git",
            }
            for repository in rows
        ]


# Save repository metadata, then initialize the corresponding bare Git repository.
@app.post("/api/repos", status_code=201)
async def new_repo(request: Request):
    user = require(request)
    payload = await body(request)
    repository_name = valid_name(str(payload.get("name", "")))
    description = str(payload.get("description", ""))[:500]
    private = bool(payload.get("private", True))
    with connect() as database:
        try:
            cursor = database.execute(
                "INSERT INTO repos(owner_id,name,description,private,created_at) VALUES(?,?,?,?,?)",
                (
                    user["id"],
                    repository_name,
                    description,
                    int(private),
                    int(time.time()),
                ),
            )
            database.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Repository already exists")
    repository_path = (
        REPOSITORY_DIRECTORY / str(user["id"]) / (repository_name + ".git")
    )
    repository_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["git", "init", "--bare", str(repository_path)],
            check=True,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        with connect() as database:
            database.execute("DELETE FROM repos WHERE id=?", (cursor.lastrowid,))
            database.commit()
        raise HTTPException(500, f"Git init failed: {error}")
    return {
        "owner": user["username"],
        "name": repository_name,
        "description": description,
        "private": private,
        "clone_url": f"/{quote(user['username'])}/{quote(repository_name)}.git",
    }


@app.delete("/api/repos/{name}")
def remove_repo(name: str, request: Request):
    user = require(request)
    with connect() as database:
        repository = database.execute(
            "SELECT * FROM repos WHERE owner_id=? AND name=? COLLATE NOCASE",
            (user["id"], name),
        ).fetchone()
        if not repository:
            raise HTTPException(404, "Repository not found")
        database.execute("DELETE FROM repos WHERE id=?", (repository["id"],))
        database.commit()
    shutil.rmtree(
        REPOSITORY_DIRECTORY
        / str(repository["owner_id"])
        / (repository["name"] + ".git"),
        ignore_errors=True,
    )
    return {"ok": True}


@app.get("/api/repos/{owner}/{name}/commits")
def commits(owner: str, name: str, request: Request):
    repository = find_repo(owner, name)
    if not repository:
        raise HTTPException(404, "Repository not found")
    user = user_for(request)
    if repository["private"] and (not user or user["id"] != repository["owner_id"]):
        raise HTTPException(404, "Repository not found")
    git_result = subprocess.run(
        [
            "git",
            "--git-dir",
            str(
                REPOSITORY_DIRECTORY
                / str(repository["owner_id"])
                / (repository["name"] + ".git")
            ),
            "log",
            "--all",
            "-20",
            "--format=%H%x09%h%x09%s%x09%an%x09%cI",
        ],
        capture_output=True,
        text=True,
    )
    if git_result.returncode:
        return []
    return [
        dict(
            zip(
                ("id", "short_id", "message", "author", "date"),
                commit_line.split("\t", 4),
            )
        )
        for commit_line in git_result.stdout.splitlines()
    ]


# Centralize repository visibility checks so private data is not exposed to other users.
def accessible_repo(owner, name, request):
    repository = find_repo(owner, name)
    if not repository:
        raise HTTPException(404, "Repository not found")
    current_user = user_for(request)
    if repository["private"] and (
        not current_user or current_user["id"] != repository["owner_id"]
    ):
        raise HTTPException(404, "Repository not found")
    return repository, current_user


# Run Git against a specific bare repository and enforce a timeout.
def run_git(repository, *arguments, check=True, **options):
    command = [
        "git",
        "--git-dir",
        str(
            REPOSITORY_DIRECTORY
            / str(repository["owner_id"])
            / (repository["name"] + ".git")
        ),
        *arguments,
    ]
    try:
        return subprocess.run(
            command, check=check, capture_output=True, text=True, timeout=30, **options
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "Git command timed out")


def resolve_branch(repository, requested_branch=None):
    if requested_branch:
        branch = requested_branch
    else:
        result = run_git(
            repository, "symbolic-ref", "--quiet", "--short", "HEAD", check=False
        )
        branch = result.stdout.strip() if result.returncode == 0 else "main"
    if not branch or branch.startswith("-") or "\x00" in branch:
        raise HTTPException(422, "Invalid branch name")
    result = run_git(repository, "check-ref-format", "--branch", branch, check=False)
    if result.returncode:
        raise HTTPException(422, "Invalid branch name")
    return branch


# Reject traversal and absolute paths before mapping a request path into a worktree.
def safe_file_path(value):
    from pathlib import PurePosixPath

    path = PurePosixPath(value)
    if (
        not value
        or path.is_absolute()
        or "\\" in value
        or ":" in value
        or any(part in ("..", ".") for part in path.parts)
        or "\x00" in value
    ):
        raise HTTPException(422, "Invalid file path")
    return path.as_posix()


@app.get("/api/repos/{owner}/{name}")
def repository_info(owner: str, name: str, request: Request):
    repository, _ = accessible_repo(owner, name, request)
    return {
        "owner": repository["username"],
        "name": repository["name"],
        "description": repository["description"],
        "private": bool(repository["private"]),
        "clone_url": f"/{quote(repository['username'])}/{quote(repository['name'])}.git",
    }


@app.get("/api/repos/{owner}/{name}/branches")
def branches(owner: str, name: str, request: Request):
    repository, _ = accessible_repo(owner, name, request)
    result = run_git(
        repository, "for-each-ref", "--format=%(refname:short)", "refs/heads"
    )
    current = resolve_branch(repository)
    return {"branches": result.stdout.splitlines(), "default": current}


# Convert Git tree output into entries suitable for the browser file browser.
@app.get("/api/repos/{owner}/{name}/tree")
def repository_tree(
    owner: str,
    name: str,
    request: Request,
    requested_path: str = Query(default="", alias="path"),
    branch_name: str | None = Query(default=None, alias="branch"),
):
    repository, _ = accessible_repo(owner, name, request)
    branch_name = resolve_branch(repository, branch_name)
    path_prefix = safe_file_path(requested_path) if requested_path else ""
    git_ref = f"refs/heads/{branch_name}"
    ref_result = run_git(repository, "rev-parse", "--verify", git_ref, check=False)
    if ref_result.returncode:
        return {"branch": branch_name, "path": path_prefix, "entries": []}
    git_result = run_git(
        repository, "ls-tree", "-r", "-z", git_ref, "--", path_prefix or "."
    )
    tree_entries = []
    for tree_item in git_result.stdout.split("\0"):
        if not tree_item:
            continue
        file_metadata, repository_path = tree_item.split("\t", 1)
        file_mode, object_kind, object_id = file_metadata.split()
        relative_path = (
            repository_path[len(path_prefix.rstrip("/") + "/") :]
            if path_prefix and repository_path.startswith(path_prefix.rstrip("/") + "/")
            else repository_path
        )
        if not relative_path:
            continue
        first_component, path_separator, remaining_path = relative_path.partition("/")
        if path_separator:
            if first_component not in {
                tree_entry["name"] for tree_entry in tree_entries
            }:
                tree_entries.append(
                    {
                        "name": first_component,
                        "path": f"{path_prefix}/{first_component}".strip("/"),
                        "type": "tree",
                    }
                )
        else:
            tree_entries.append(
                {
                    "name": first_component,
                    "path": f"{path_prefix}/{first_component}".strip("/"),
                    "type": "blob",
                    "mode": file_mode,
                    "object_id": object_id,
                }
            )
    tree_entries.sort(
        key=lambda tree_entry: (
            tree_entry["type"] != "tree",
            tree_entry["name"].lower(),
        )
    )
    return {"branch": branch_name, "path": path_prefix, "entries": tree_entries}


@app.get("/api/repos/{owner}/{name}/file")
def get_file(
    owner: str,
    name: str,
    request: Request,
    requested_path: str = Query(alias="path"),
    branch_name: str | None = Query(default=None, alias="branch"),
):
    repository, _ = accessible_repo(owner, name, request)
    file_path = safe_file_path(requested_path)
    branch_name = resolve_branch(repository, branch_name)
    git_result = run_git(
        repository, "show", f"refs/heads/{branch_name}:{file_path}", check=False
    )
    if git_result.returncode:
        raise HTTPException(404, "File not found")
    return {"path": file_path, "branch": branch_name, "content": git_result.stdout}


# File edits happen in a temporary clone, then become a commit pushed to the bare repository.
@app.put("/api/repos/{owner}/{name}/file")
async def save_file(owner: str, name: str, request: Request):
    repository, current_user = accessible_repo(owner, name, request)
    if not current_user or current_user["id"] != repository["owner_id"]:
        raise HTTPException(403, "Only the repository owner can edit files")
    payload = await body(request)
    file_path = safe_file_path(str(payload.get("path", "")))
    content = str(payload.get("content", ""))
    if len(content.encode("utf-8")) > 1_000_000:
        raise HTTPException(413, "Files must be smaller than 1 MB")
    message = str(payload.get("message", "Update " + file_path)).strip()[:200]
    if not message:
        raise HTTPException(422, "Commit message is required")
    branch_name = resolve_branch(repository, str(payload.get("branch", "")) or None)
    bare_repository_path = (
        REPOSITORY_DIRECTORY
        / str(repository["owner_id"])
        / (repository["name"] + ".git")
    )
    import tempfile

    with tempfile.TemporaryDirectory(prefix="minigit-edit-") as temporary_directory:
        working_tree = Path(temporary_directory) / "worktree"
        try:
            clone_result = subprocess.run(
                [
                    "git",
                    "clone",
                    "--quiet",
                    str(bare_repository_path),
                    str(working_tree),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if clone_result.returncode:
                raise HTTPException(409, "Unable to prepare working copy")
            checkout_result = subprocess.run(
                ["git", "-C", str(working_tree), "checkout", "-B", branch_name],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if checkout_result.returncode:
                raise HTTPException(409, "Unable to check out branch")
            target_file = working_tree.joinpath(*file_path.split("/"))
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text(content, encoding="utf-8", newline="")
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(working_tree),
                    "config",
                    "user.name",
                    current_user["username"],
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(working_tree),
                    "config",
                    "user.email",
                    f"{current_user['username']}@users.noreply.minigit.local",
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            subprocess.run(
                ["git", "-C", str(working_tree), "add", "--", file_path],
                check=True,
                capture_output=True,
                timeout=30,
            )
            commit_result = subprocess.run(
                ["git", "-C", str(working_tree), "commit", "-m", message],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if commit_result.returncode:
                raise HTTPException(409, "No changes to commit")
            push_result = subprocess.run(
                [
                    "git",
                    "-C",
                    str(working_tree),
                    "push",
                    "origin",
                    f"HEAD:refs/heads/{branch_name}",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if push_result.returncode:
                raise HTTPException(
                    409,
                    "Push failed; the branch may have changed. Refresh and try again.",
                )
        except subprocess.TimeoutExpired:
            raise HTTPException(504, "Git operation timed out")
    return {"ok": True, "path": file_path, "branch": branch_name, "message": message}


# Reuse the temporary-clone, commit, and push flow for folder and deletion operations.
def commit_worktree_change(repository, user, branch_name, commit_message, change):
    bare_repository_path = (
        REPOSITORY_DIRECTORY
        / str(repository["owner_id"])
        / (repository["name"] + ".git")
    )
    with tempfile.TemporaryDirectory(prefix="minigit-change-") as temporary_directory:
        working_tree = Path(temporary_directory) / "worktree"
        try:
            clone_result = subprocess.run(
                [
                    "git",
                    "clone",
                    "--quiet",
                    str(bare_repository_path),
                    str(working_tree),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if clone_result.returncode:
                raise HTTPException(409, "Unable to prepare working copy")
            checkout_result = subprocess.run(
                ["git", "-C", str(working_tree), "checkout", "-B", branch_name],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if checkout_result.returncode:
                raise HTTPException(409, "Unable to check out branch")
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(working_tree),
                    "config",
                    "user.name",
                    user["username"],
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(working_tree),
                    "config",
                    "user.email",
                    f"{user['username']}@users.noreply.minigit.local",
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            change(working_tree)
            subprocess.run(
                ["git", "-C", str(working_tree), "add", "-A", "--", "."],
                check=True,
                capture_output=True,
                timeout=30,
            )
            commit_result = subprocess.run(
                ["git", "-C", str(working_tree), "commit", "-m", commit_message],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if commit_result.returncode:
                raise HTTPException(409, "No changes to commit")
            push_result = subprocess.run(
                [
                    "git",
                    "-C",
                    str(working_tree),
                    "push",
                    "origin",
                    f"HEAD:refs/heads/{branch_name}",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if push_result.returncode:
                raise HTTPException(409, "Push failed; refresh and try again")
        except subprocess.TimeoutExpired:
            raise HTTPException(504, "Git operation timed out")


@app.post("/api/repos/{owner}/{name}/directory", status_code=201)
async def create_directory(owner: str, name: str, request: Request):
    repository, current_user = accessible_repo(owner, name, request)
    if not current_user or current_user["id"] != repository["owner_id"]:
        raise HTTPException(403, "Only the repository owner can create directories")
    payload = await body(request)
    directory_path = safe_file_path(str(payload.get("path", "")))
    branch_name = resolve_branch(repository, str(payload.get("branch", "")) or None)
    commit_message = str(payload.get("message", f"Create directory {directory_path}"))[
        :200
    ]

    def add_directory(working_tree):
        target_directory = working_tree.joinpath(*directory_path.split("/"))
        if target_directory.exists():
            raise HTTPException(409, "A file or directory already exists at this path")
        target_directory.mkdir(parents=True, exist_ok=True)
        (target_directory / ".gitkeep").write_text("", encoding="utf-8")

    commit_worktree_change(
        repository, current_user, branch_name, commit_message, add_directory
    )
    return {"ok": True, "path": directory_path, "branch": branch_name}


@app.delete("/api/repos/{owner}/{name}/path")
async def delete_repository_path(owner: str, name: str, request: Request):
    repository, current_user = accessible_repo(owner, name, request)
    if not current_user or current_user["id"] != repository["owner_id"]:
        raise HTTPException(403, "Only the repository owner can delete files")
    payload = await body(request)
    target_path = safe_file_path(str(payload.get("path", "")))
    branch_name = resolve_branch(repository, str(payload.get("branch", "")) or None)
    commit_message = str(payload.get("message", f"Delete {target_path}"))[:200]

    def remove_path(working_tree):
        target = working_tree.joinpath(*target_path.split("/"))
        if not target.exists():
            raise HTTPException(404, "File or directory not found")
        result = subprocess.run(
            ["git", "-C", str(working_tree), "rm", "-r", "--", target_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode:
            raise HTTPException(404, "No tracked files found at this path")

    commit_worktree_change(
        repository, current_user, branch_name, commit_message, remove_path
    )
    return {"ok": True, "path": target_path, "branch": branch_name}


# Git smart HTTP endpoint used by standard clone, fetch, pull, and push commands.
@app.get("/{owner}/{repository}.git", include_in_schema=False)
@app.api_route(
    "/{owner}/{repository}.git/{git_path:path}",
    methods=["GET", "POST"],
    include_in_schema=False,
)
async def git_http(owner: str, repository: str, request: Request, git_path: str = ""):
    repository = find_repo(owner, repository)
    if not repository:
        raise HTTPException(404, "Repository not found")
    user = user_for(request)
    git_service = request.query_params.get("service", "")
    is_write_operation = (
        request.method == "POST"
        or git_path.startswith("git-receive-pack")
        or git_service == "git-receive-pack"
    )
    if is_write_operation and (not user or user["id"] != repository["owner_id"]):
        raise HTTPException(401, "Valid owner access token required to push")
    if (
        not is_write_operation
        and repository["private"]
        and (not user or user["id"] != repository["owner_id"])
    ):
        raise HTTPException(404, "Repository not found")
    git_executable = shutil.which("git")
    if not git_executable:
        raise HTTPException(500, "Git executable not found")
    request_body = await request.body()
    cgi_environment = os.environ.copy()
    cgi_environment.update(
        {
            "GIT_PROJECT_ROOT": str(REPOSITORY_DIRECTORY),
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": f"/{repository['owner_id']}/{repository['name']}.git"
            + (("/" + git_path) if git_path else ""),
            "QUERY_STRING": request.url.query,
            "REQUEST_METHOD": request.method,
            "CONTENT_TYPE": request.headers.get("content-type", ""),
            "CONTENT_LENGTH": str(len(request_body)),
            "REMOTE_USER": user["username"] if user else "",
            "REMOTE_ADDR": request.client.host if request.client else "",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "GATEWAY_INTERFACE": "CGI/1.1",
            "HTTP_GIT_PROTOCOL": request.headers.get("git-protocol", ""),
        }
    )
    try:
        git_process = subprocess.Popen(
            [git_executable, "http-backend"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=cgi_environment,
        )
        backend_output, _ = git_process.communicate(request_body, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HTTPException(502, f"Git backend failed: {error}")
    response_headers, header_separator, response_body = backend_output.partition(
        b"\r\n\r\n"
    )
    if not header_separator:
        response_headers, header_separator, response_body = backend_output.partition(
            b"\n\n"
        )
    if not header_separator:
        raise HTTPException(502, "Invalid Git backend response")
    response_header_map = {}
    response_status = 200
    for header_line in response_headers.decode("latin-1").splitlines():
        if ":" not in header_line:
            continue
        header_name, header_value = header_line.split(":", 1)
        if header_name.lower() == "status":
            try:
                response_status = int(header_value.strip().split()[0])
            except (ValueError, IndexError):
                pass
        else:
            response_header_map[header_name] = header_value.strip()
    return Response(
        response_body,
        status_code=response_status,
        headers=response_header_map,
    )


@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE


# The complete single-page browser interface is embedded as one HTML response.
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MiniGit</title>
<style>
:root{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#1f2328;background:#fff;font-size:14px}*{box-sizing:border-box}body{margin:0}button,input,textarea,select{font:inherit}button{cursor:pointer}.top{height:56px;border-bottom:1px solid #d1d9e0;display:flex;align-items:center;gap:14px;padding:0 max(calc((100vw - 1280px)/2),24px);background:#f6f8fa}.logo{font-weight:700;font-size:19px;color:#1f2328;cursor:pointer}.search{width:min(360px,35vw);padding:7px 10px;border:1px solid #d1d9e0;border-radius:6px;background:white}.right{margin-left:auto;display:flex;gap:8px;align-items:center}.button{padding:6px 10px;border:1px solid #d1d9e0;border-radius:6px;background:#f6f8fa;color:#1f2328}.button:hover{background:#eaeef2}.primary{background:#e87500;color:white;border-color:#e87500}.primary:hover{background:#cf6800}.danger{color:#cf222e}.layout{max-width:1280px;margin:24px auto;padding:0 24px}.muted{color:#656d76}.hidden{display:none!important}.auth{max-width:420px;margin:70px auto;border:1px solid #d1d9e0;border-radius:8px;padding:28px}.auth input,.field{display:block;width:100%;padding:10px;margin:10px 0;border:1px solid #d1d9e0;border-radius:6px}.repo-layout{display:grid;grid-template-columns:260px minmax(0,1fr);gap:32px}.sidebar{border-right:1px solid #d8dee4;padding-right:20px}.repo-card{padding:14px 0;border-bottom:1px solid #d8dee4}.repo-card a,.link{color:#e87500;cursor:pointer;text-decoration:none}.repo-card a:hover,.link:hover{text-decoration:underline}.repo-head{display:flex;align-items:center;gap:12px;border-bottom:1px solid #d8dee4;padding-bottom:14px}.repo-head h1{font-size:21px;font-weight:500;margin:0}.repo-head .spacer{flex:1}.repository-page{margin-top:12px}.repository-page .repo-head{gap:8px;padding-bottom:8px}.repository-description{margin:8px 0}.repository-page .tabs{margin:0 0 8px}.repository-page .tab{padding:7px 2px}.tabs{display:flex;gap:24px;border-bottom:1px solid #d8dee4;margin:12px 0 10px}.tab{padding:10px 2px;color:#656d76;cursor:pointer}.tab.active{color:#1f2328;border-bottom:2px solid #e87500;font-weight:600}.panel{border:1px solid #d1d9e0;border-radius:6px;margin:12px 0;overflow:hidden}.panel-title{background:#f6f8fa;padding:12px 16px;border-bottom:1px solid #d1d9e0}.entry{display:flex;gap:12px;padding:10px 16px;border-bottom:1px solid #eaeef2}.entry:last-child{border-bottom:0}.entry .file-name{color:#e87500;cursor:pointer;flex:1}.entry .file-name:hover{text-decoration:underline}.crumb{margin:12px 0}.code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre;overflow:auto;padding:18px;margin:0;background:#fff;line-height:1.6}.editor{width:100%;min-height:420px;font:13px ui-monospace,Consolas,monospace;padding:16px;border:0;resize:vertical}.commit{padding:10px 16px;border-bottom:1px solid #eaeef2}.commit:last-child{border:0}.token{display:flex;align-items:center;gap:16px;padding:14px;border-bottom:1px solid #eaeef2}.token .spacer{flex:1}.flash{padding:12px;border-radius:6px;background:#ddf4ff;margin:12px 0}.error{background:#ffebe9;color:#cf222e}.modal{position:fixed;inset:0;background:#0006;display:grid;place-items:center}.modal>div{background:white;padding:24px;border-radius:8px;width:min(500px,90vw)}@media(max-width:750px){.repo-layout{grid-template-columns:1fr}.sidebar{border:0;padding:0}.search{display:none}.layout{padding:0 14px}.top{padding:0 14px}}
</style><style>.context-menu{position:fixed;z-index:1000;min-width:190px;padding:6px;background:#fff;border:1px solid #d1d9e0;border-radius:8px;box-shadow:0 8px 24px #1f232833}.context-menu button{display:block;width:100%;padding:8px 12px;border:0;border-radius:4px;text-align:left;background:#fff;color:#1f2328}.context-menu button:hover{background:#f6f8fa}.context-menu .menu-danger{color:#cf222e}.entry{display:flex;gap:12px;padding:10px 16px;border-bottom:1px solid #eaeef2}.entry:last-child{border-bottom:0}.entry .file-name{color:#e87500;cursor:pointer;flex:1}.entry .file-name:hover{text-decoration:underline}.panel-title{background:#f6f8fa;padding:12px 16px;border-bottom:1px solid #d1d9e0}</style></head><body>
<header class="top"><div class="logo" onclick="navigate('')">◉ MiniGit</div><input id="search" class="search" placeholder="Find a repository…" oninput="renderRepositoryList()"><div class="right" id="topActions"><button class="button" onclick="showAuth('login')">Sign in</button><button class="button primary" onclick="showAuth('register')">Sign up</button></div></header>
<div id="root"></div><div id="contextMenu" class="context-menu hidden"></div><div id="modal" class="modal hidden" onclick="if(event.target===this)closeModal()"><div id="modalBody"></div></div>
<script>
// Shared browser state for the current user, repository, branch, and displayed view.
const state={user:null,repositories:[],owner:null,repository:null,branch:null,branches:[],path:'',view:'code',filePath:null,editMode:false,contextTarget:null};
const root=document.getElementById('root');
// Send JSON requests to the backend and turn HTTP errors into readable exceptions.
async function api(url,options={}){const response=await fetch(url,{...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});const data=await response.json().catch(()=>({}));if(!response.ok)throw Error(data.detail||response.statusText);return data}
// Escape server-provided text before inserting it into HTML templates.
function escapeHtml(value){return String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]))}
function flash(message,error=false){const element=document.getElementById('flash');if(element){element.className='flash'+(error?' error':'');element.textContent=message;setTimeout(()=>element.remove(),5000)}}
function navigate(hash){location.hash=hash?'/'+hash.replace(/^\//,''):''}
function currentHash(){return decodeURIComponent(location.hash.replace(/^#\/?/,''))}
// Restore authentication, load repository data, and render the URL currently open.
async function initialize(){try{state.user=await api('/api/me');document.getElementById('topActions').innerHTML=`<span>${escapeHtml(state.user.username)}</span><button class="button" onclick="showTokens()">Settings</button><button class="button" onclick="signOut()">Sign out</button>`;await loadRepositories();await route()}catch{state.user=null;document.getElementById('topActions').innerHTML='<button class="button" onclick="showAuth(\'login\')">Sign in</button><button class="button primary" onclick="showAuth(\'register\')">Sign up</button>';await loadRepositories();await route()}}
async function loadRepositories(){state.repositories=await api('/api/repos')}
 function showAuth(mode){root.innerHTML=`<main class="auth"><h1>${mode==='register'?'Create your account':'Sign in to MiniGit'}</h1><p class="muted">Your code, hosted your way.</p><form onsubmit="submitAuth(event,'${mode}')"><label>Username<input class="field" name="username" required autocomplete="username"></label><label>Password<input class="field" name="password" type="password" required autocomplete="${mode==='register'?'new-password':'current-password'}"></label><button class="button primary" style="width:100%">${mode==='register'?'Create account':'Sign in'}</button></form><p id="authError" class="danger"></p><p>${mode==='register'?'Already have an account?':'New to MiniGit?'} <a class="link" onclick="showAuth('${mode==='register'?'login':'register'}')">${mode==='register'?'Sign in':'Create an account'}</a></p></main>`}
async function submitAuth(event,mode){event.preventDefault();const form=new FormData(event.target);try{await api('/api/'+mode,{method:'POST',body:JSON.stringify({username:form.get('username'),password:form.get('password')})});location.reload()}catch(error){document.getElementById('authError').textContent=error.message}}
async function signOut(){await api('/api/logout',{method:'POST'});location.reload()}
function renderRepositoryList(){const filter=(document.getElementById('search')?.value||'').toLowerCase();const items=state.repositories.filter(repo=>(repo.owner+'/'+repo.name+' '+repo.description).toLowerCase().includes(filter));const list=items.map(repo=>`<div class="repo-card"><a onclick="navigate('${escapeHtml(repo.owner)}/${escapeHtml(repo.name)}')"><b>${escapeHtml(repo.name)}</b></a><div class="muted">${repo.private?'Private':'Public'} · ${escapeHtml(repo.description||'No description')}</div></div>`).join('');const target=document.getElementById('repoList');if(target)target.innerHTML=list||'<p class="muted">No repositories found.</p>'}
function dashboard(){root.innerHTML=`<main class="layout"><div class="repo-layout"><aside class="sidebar">${state.user?'<button class="button primary" style="width:100%" onclick="newRepositoryDialog()">＋ New repository</button>':''}<h3>${state.user?'Your repositories':'Public repositories'}</h3><div id="repoList"></div>${state.user?'<a class="link" onclick="showTokens()">Manage access tokens →</a>':''}</aside><section><div class="repo-head"><div><h1>Repositories</h1><span class="muted">Browse public repositories${state.user?' and your private repositories':''}</span></div></div><div id="allRepos"></div></section></div></main>`;renderRepositoryList();const target=document.getElementById('allRepos');target.innerHTML=state.repositories.map(repo=>`<div class="panel"><div class="entry"><span>📦</span><span class="file-name" onclick="navigate('${escapeHtml(repo.owner)}/${escapeHtml(repo.name)}')"><b>${escapeHtml(repo.owner)}/${escapeHtml(repo.name)}</b></span><span class="muted">${repo.private?'🔒 Private':'Public'}</span></div><div class="entry muted">${escapeHtml(repo.description||'No description provided.')}</div></div>`).join('')||`<p class="muted">${state.user?'No repositories yet. Create one to get started.':'No public repositories are available.'}</p>`}
function newRepositoryDialog(){document.getElementById('modalBody').innerHTML='<h2>Create a new repository</h2><form onsubmit="createRepository(event)"><label>Repository name<input class="field" name="name" maxlength="40" placeholder="Letters or numbers, including non-English characters" required></label><label>Description<textarea class="field" name="description" maxlength="500" rows="3" placeholder="Description in any language"></textarea></label><label><input type="checkbox" name="private" checked> Private repository</label><p><button class="button" type="button" onclick="closeModal()">Cancel</button> <button class="button primary">Create repository</button></p></form>';document.getElementById('modal').classList.remove('hidden')}
function closeModal(){document.getElementById('modal').classList.add('hidden')}
async function createRepository(event){event.preventDefault();const form=new FormData(event.target);try{const repo=await api('/api/repos',{method:'POST',body:JSON.stringify({name:form.get('name'),description:form.get('description'),private:form.has('private')})});closeModal();await loadRepositories();navigate(repo.owner+'/'+repo.name)}catch(error){alert(error.message)}}
// Interpret the hash URL and select the dashboard, settings, or repository page.
async function route(){const parts=currentHash().split('/').filter(Boolean);if(!parts.length){state.branch=null;dashboard();return}if(parts.length===1&&parts[0]==='settings'){showTokens();return}if(parts.length<2){dashboard();return}const changedRepository=state.owner!==parts[0]||state.repository!==parts[1];state.owner=parts[0];state.repository=parts[1];if(changedRepository)state.branch=null;state.path=parts.slice(2).join('/');state.filePath=null;state.view='code';await renderRepository()}
// Load repository details and choose the code, file, or commit display.
async function renderRepository(){try{const repo=await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}`);const branchData=await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/branches`);state.branches=branchData.branches;state.branch=state.branch||branchData.default;const isOwner=state.user&&state.user.username.toLowerCase()===repo.owner.toLowerCase();root.innerHTML=`<main class="layout repository-page"><div class="repo-head"><h1><a class="link" onclick="navigate('${escapeHtml(repo.owner)}')">${escapeHtml(repo.owner)}</a> / <b>${escapeHtml(repo.name)}</b></h1><span class="muted">${repo.private?'🔒 Private':'Public'}</span><span class="spacer"></span>${isOwner?'<button class="button" onclick="newFile()">＋ Add file</button><button class="button danger" onclick="deleteRepository()">Delete</button>':''}<button class="button" onclick="showCloneDialog()">Clone</button></div><p class="muted repository-description">${escapeHtml(repo.description||'')}</p><div class="tabs"><div class="tab ${state.view==='code'?'active':''}" onclick="setView('code')">Code</div><div class="tab ${state.view==='commits'?'active':''}" onclick="setView('commits')">Commits</div></div><div id="flash"></div><div id="repoContent"></div></main>`;if(state.view==='commits')await renderCommits();else if(state.filePath)await renderFile(isOwner);else await renderTree(isOwner)}catch(error){root.innerHTML=`<main class="layout"><h2>Repository unavailable</h2><p class="muted">${escapeHtml(error.message)}</p><button class="button" onclick="navigate('')">Back to repositories</button></main>`}}
async function setView(view){state.view=view;state.filePath=null;await renderRepository()}
// Request and display the selected branch directory listing.
async function renderTree(isOwner){const query=new URLSearchParams({branch:state.branch});if(state.path)query.set('path',state.path);const data=await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/tree?${query}`);const parent=state.path.includes('/')?state.path.slice(0,state.path.lastIndexOf('/')):'';const rows=(state.path?`<div class="entry" oncontextmenu="showContextMenu(event,'tree','${escapeHtml(parent)}')"><span>📁</span><span class="file-name" onclick="openDirectory('${escapeHtml(parent)}')">..</span></div>`:'')+data.entries.filter(entry=>entry.name!=='.gitkeep').map(entry=>`<div class="entry" oncontextmenu="showContextMenu(event,'${entry.type}','${escapeHtml(entry.path)}')"><span>${entry.type==='tree'?'📁':'📄'}</span><span class="file-name" onclick="${entry.type==='tree'?`openDirectory('${escapeHtml(entry.path)}')`:`openFile('${escapeHtml(entry.path)}')`}">${escapeHtml(entry.name)}</span><span class="muted">${entry.type==='tree'?'Directory':''}</span></div>`).join('');document.getElementById('repoContent').innerHTML=`<div class="panel" oncontextmenu="showContextMenu(event,'tree','${escapeHtml(state.path)}')"><div class="panel-title"><select onchange="changeBranch(this.value)">${state.branches.map(branch=>`<option ${branch===state.branch?'selected':''}>${escapeHtml(branch)}</option>`).join('')}${!state.branches.length?`<option>${escapeHtml(state.branch)}</option>`:''}</select> <span class="crumb">${state.path?escapeHtml(state.path):'Repository files'}</span><span style="float:right" class="muted">${isOwner?'Right-click for file and folder actions':'Read-only'}</span></div>${rows||'<div class="entry muted">Empty directory. Right-click here to create a file or folder.</div>'}</div>`}
async function changeBranch(branch){state.branch=branch;await renderTree(state.user&&state.user.username.toLowerCase()===state.owner.toLowerCase())}
async function openDirectory(path){state.path=path;state.filePath=null;await renderTree(state.user&&state.user.username.toLowerCase()===state.owner.toLowerCase())}
async function openFile(path){state.filePath=path;state.editMode=false;await renderRepository()}
async function renderFile(isOwner){const query=new URLSearchParams({path:state.filePath,branch:state.branch});const file=await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/file?${query}`);document.getElementById('repoContent').innerHTML=`<div class="panel"><div class="panel-title"><a class="link" onclick="state.filePath=null;renderRepository()">${escapeHtml(state.repository)}</a> / ${escapeHtml(file.path)} <span class="muted">(${escapeHtml(file.branch)})</span><span style="float:right">${isOwner?(state.editMode?'<button class="button" onclick="state.editMode=false;renderRepository()">Cancel</button>':'<button class="button" onclick="state.editMode=true;renderRepository()">Edit</button>'):''}</span></div>${isOwner&&state.editMode?`<textarea id="fileContent" class="editor" spellcheck="false">${escapeHtml(file.content)}</textarea><div class="entry"><input id="commitMessage" class="field" style="margin:0" value="Update ${escapeHtml(file.path)}"><button class="button primary" onclick="saveFile()">Commit changes</button></div>`:`<pre class="code">${escapeHtml(file.content)}</pre>`}</div>`}
function newFile(directoryPath=''){state.filePath='';state.editMode=true;renderRepository().then(()=>{const content=document.getElementById('repoContent');content.innerHTML=`<div class="panel"><div class="panel-title">Create new file</div><div class="entry"><input id="newFilePath" class="field" value="${escapeHtml(directoryPath?directoryPath+'/':'')}" placeholder="path/to/file" style="margin:0"></div><textarea id="fileContent" class="editor" spellcheck="false"></textarea><div class="entry"><input id="commitMessage" class="field" value="Create file" style="margin:0"><button class="button primary" onclick="saveFile(true)">Commit new file</button></div></div>`})}
// Only the repository owner can open the file and folder action menu.
function showContextMenu(event,type,path){event.preventDefault();event.stopPropagation();if(!state.user||state.user.username.toLowerCase()!==state.owner.toLowerCase())return;const menu=document.getElementById('contextMenu');state.contextTarget={type,path};let actions='';if(type==='blob'){actions='<button onclick="contextViewFile()">View code</button><button onclick="contextEditFile()">Edit code</button><button class="menu-danger" onclick="contextDeletePath()">Delete file</button>'}else{actions=`<button onclick="contextCreateFile()">Create file here</button><button onclick="contextCreateDirectory()">Create folder here</button>${path?'<button class="menu-danger" onclick="contextDeletePath()">Delete folder</button>':''}`}menu.innerHTML=actions;menu.classList.remove('hidden');menu.style.left=Math.min(event.clientX,window.innerWidth-menu.offsetWidth-8)+'px';menu.style.top=Math.min(event.clientY,window.innerHeight-menu.offsetHeight-8)+'px'}
function hideContextMenu(){document.getElementById('contextMenu').classList.add('hidden')}
function contextViewFile(){const target=state.contextTarget;hideContextMenu();openFile(target.path)}
function contextEditFile(){const target=state.contextTarget;hideContextMenu();state.filePath=target.path;state.editMode=true;renderRepository()}
function contextCreateFile(){const target=state.contextTarget;hideContextMenu();newFile(target.path)}
async function contextCreateDirectory(){const target=state.contextTarget;hideContextMenu();const name=prompt('Folder name');if(!name)return;const path=(target.path?target.path+'/':'')+name;try{await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/directory`,{method:'POST',body:JSON.stringify({path,branch:state.branch})});state.path=target.path;await renderRepository()}catch(error){alert(error.message)}}
async function contextDeletePath(){const target=state.contextTarget;hideContextMenu();const label=target.type==='tree'?'folder':'file';if(!confirm(`Delete ${label} "${target.path}"? This creates a commit.`))return;try{await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/path`,{method:'DELETE',body:JSON.stringify({path:target.path,branch:state.branch})});state.path=target.path.includes('/')?target.path.slice(0,target.path.lastIndexOf('/')):'';await renderRepository()}catch(error){alert(error.message)}}
document.addEventListener('click',hideContextMenu);document.addEventListener('scroll',hideContextMenu,true);document.addEventListener('keydown',event=>{if(event.key==='Escape')hideContextMenu()});
// Submit edited content and a commit message to the backend.
async function saveFile(isNew=false){const path=isNew?document.getElementById('newFilePath').value:state.filePath;try{await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/file`,{method:'PUT',body:JSON.stringify({path,content:document.getElementById('fileContent').value,message:document.getElementById('commitMessage').value,branch:state.branch})});state.path=path.includes('/')?path.slice(0,path.lastIndexOf('/')):'';state.filePath=null;await renderRepository()}catch(error){alert(error.message)}}
// Display the recent commit history returned by the API.
async function renderCommits(){const data=await api(`/api/repos/${encodeURIComponent(state.owner)}/${encodeURIComponent(state.repository)}/commits`);document.getElementById('repoContent').innerHTML='<div class="panel">'+(data.map(commit=>`<div class="commit"><b>${escapeHtml(commit.message)}</b><div class="muted">${escapeHtml(commit.author)} committed ${escapeHtml(new Date(commit.date).toLocaleString())} · <code>${escapeHtml(commit.short_id)}</code></div></div>`).join('')||'<div class="entry muted">No commits yet.</div>')+'</div>'}
// Present a clone command for the currently selected repository.
function showCloneDialog(){const cloneCommand=`git clone ${location.origin}/${state.owner}/${state.repository}.git`;document.getElementById('modalBody').innerHTML=`<h2>Clone repository</h2><p class="muted">Use Git to create a local copy of this repository.</p><div class="panel"><div class="entry"><code id="cloneCommand">${escapeHtml(cloneCommand)}</code></div></div><button class="button primary" onclick="copyCloneCommand()">Copy command</button> <button class="button" onclick="closeModal()">Close</button>`;document.getElementById('modal').classList.remove('hidden')}async function copyCloneCommand(){const command=document.getElementById('cloneCommand').textContent;try{await navigator.clipboard.writeText(command);flash('Clone command copied')}catch{const field=document.createElement('textarea');field.value=command;document.body.appendChild(field);field.select();document.execCommand('copy');field.remove();flash('Clone command copied')}closeModal()}
async function deleteRepository(){if(confirm('Permanently delete this repository and all its code?')){await api(`/api/repos/${encodeURIComponent(state.repository)}`,{method:'DELETE'});await loadRepositories();navigate('')}}
// Render personal access-token settings for the signed-in user.
async function showTokens(){if(!state.user){showAuth('login');return}root.innerHTML=`<main class="layout"><h1>Personal access tokens</h1><p class="muted">Tokens can authenticate Git over HTTPS and API requests. Treat them like passwords.</p><div class="panel"><div class="panel-title"><b>Generate a new token</b></div><div class="entry"><input id="tokenName" class="field" placeholder="Token name, e.g. Laptop" style="margin:0"><button class="button primary" onclick="createToken()">Generate token</button></div><div id="newToken"></div></div><div class="panel"><div class="panel-title">Active tokens</div><div id="tokenList"></div></div><button class="button" onclick="navigate('')">Back</button></main>`;await loadTokens()}
async function loadTokens(){const data=await api('/api/tokens');document.getElementById('tokenList').innerHTML=data.map(token=>`<div class="token"><b>${escapeHtml(token.name)}</b><span class="muted">Created ${escapeHtml(new Date(token.created_at*1000).toLocaleDateString())}</span><span class="spacer"></span><button class="button danger" onclick="revokeToken(${token.id})">Revoke</button></div>`).join('')||'<div class="entry muted">No active tokens.</div>'}
async function createToken(){try{const token=await api('/api/tokens',{method:'POST',body:JSON.stringify({name:document.getElementById('tokenName').value})});document.getElementById('newToken').innerHTML=`<div class="flash">Copy this token now. It will only be shown once.<pre class="code">${escapeHtml(token.token)}</pre></div>`;await loadTokens()}catch(error){alert(error.message)}}
async function revokeToken(id){if(confirm('Revoke this access token?')){await api('/api/tokens/'+id,{method:'DELETE'});await loadTokens()}}
window.addEventListener('hashchange',()=>{if(state.user)route()});initialize();
</script></body></html>"""


# Running this module directly starts the local Uvicorn development server.
if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app_refined_annotated:app", host="0.0.0.0", port=8080)
