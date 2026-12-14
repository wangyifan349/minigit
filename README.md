# MiniGit

🚀 A lightweight, self-hosted Git hosting service powered by FastAPI and native Git.

## ✨ Features

- 👤 Register, sign in, and manage your account.
- 🔑 Create and revoke personal access tokens.
- 📦 Create and manage public or private repositories.
- 🌿 Browse repository files, branches, and commit history.
- ✏️ Create folders and files, edit code online, and commit changes.
- ⬇️ Clone, fetch, pull, and push with standard Git commands over HTTP.
- 🛠️ Use the FastAPI API and interactive API documentation.
- 🚫 Focus on code hosting: no issues or pull requests.

## 📋 Requirements

- Python 3.10 or later
- Git installed and available on `PATH`

## 🪟 Install and run on Windows

Open PowerShell and run the following commands:

```powershell
git clone https://github.com/wangyifan349/minigit.git
cd minigit
py -m pip install fastapi "uvicorn[standard]"
$env:MINIGIT_SECRET = "replace-this-with-a-long-random-secret"
py app_refined.py
```

The server listens on **http://127.0.0.1:8080**. Open that address in your browser to register or sign in. Interactive API documentation is available at **http://127.0.0.1:8080/docs**.

## 🔧 Git usage

Create an access token in your account settings. When Git prompts for credentials, enter your MiniGit username and use the access token as the password.

```bash
git clone http://127.0.0.1:8080/<username>/<repository>.git
```

Public repositories allow anonymous reads. Private repositories require authentication. Pushing requires an access token belonging to the repository owner.

## 💾 Data storage

The SQLite database and bare Git repositories are stored in the `data/` directory by default. Set the `MINIGIT_DATA` environment variable to choose a different location. Back up this directory to preserve accounts, tokens, and repositories.

AGPL3.0-ONLY
