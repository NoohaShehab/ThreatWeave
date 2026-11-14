# ThreatWeave

**ThreatWeave** is an agentic AI-powered SIEM (Security Information and Event Management) MVP. It aims to support security log ingestion, detection, investigation, correlation, incident reporting, and human-approved response actions.

> **Current status:** Project scaffolding is ready. Most modules are placeholders and are not implemented yet.

## Repository structure

```text
ThreatWeave/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── api/
│   │   ├── core/
│   │   ├── schemas/
│   │   ├── modules/
│   │   └── infrastructure/
│   ├── tests/
│   ├── pyproject.toml
│   └── uv.lock
├── frontend/
├── configs/
├── rules/
├── docker-compose.yml
├── .env.example
└── README.md
```

## Prerequisites

- **Git**
- **VS Code** (recommended)
- **uv** (Python package and environment manager)

We use **Python 3.12** for backend development. `uv` can install that version when needed.

### Install uv (Windows / PowerShell)

```powershell
winget install --id=astral-sh.uv -e
```

Close and reopen the terminal (and restart VS Code if needed), then check:

```powershell
uv --version
```

For other operating systems, see the [official uv installation guide](https://docs.astral.sh/uv/getting-started/installation/).

## First-time setup (backend)

### 1. Clone the private repository

```powershell
git clone https://github.com/NoohaShehab/ThreatWeave.git
cd ThreatWeave
```

You need access to the private GitHub repository.

### 2. Enter the backend directory

```powershell
cd backend
```

**Important:** Run the backend dependency commands from `backend/`, because `pyproject.toml` and `uv.lock` are there.

### 3. Install Python and dependencies

```powershell
uv sync --python 3.12 --extra dev
```

This creates **`backend/.venv/`** and installs the dependencies described by `pyproject.toml` and `uv.lock`, including the optional development dependencies (`pytest`, `httpx`).

You do **not** need to run `python -m venv`, manually activate the environment, or generate a `requirements.txt`.

If VS Code asks you to select a Python interpreter, use:

```text
backend/.venv/Scripts/python.exe
```

### 4. Run the FastAPI backend

From `backend/`:

```powershell
uv run --extra dev python -m uvicorn app.main:app --reload
```

Visit:

- Health check: http://127.0.0.1:8000/health
- API docs: http://127.0.0.1:8000/docs

Stop the server with **Ctrl+C**.

### 5. Run tests

```powershell
uv run --extra dev python -m pytest
```

> Tests are still being developed; an empty test suite may report that no tests were collected.

## Dependency management: our team workflow

**`uv` is the backend dependency manager.** Do not manually maintain a separate `requirements.txt`.

Run all commands below from **`backend/`**.

| Task | Command |
| --- | --- |
| Add a library used by the application | `uv add langgraph` |
| Add a library to the existing optional `dev` extra | `uv add --optional dev pytest` |
| Remove an application library | `uv remove langgraph` |
| Remove a library from the `dev` extra | `uv remove --optional dev pytest` |
| Sync dependencies after pulling changes | `uv sync --extra dev` |
| Run the backend | `uv run --extra dev python -m uvicorn app.main:app --reload` |
| Run tests | `uv run --extra dev python -m pytest` |

**Example: adding a new library**

```powershell
cd backend
uv add langgraph
```

`uv add` automatically:

1. Adds the dependency to `backend/pyproject.toml`.
2. Resolves versions and updates `backend/uv.lock`.
3. Installs or syncs packages into `backend/.venv/`.

There is **no need to type version constraints by hand** in the normal workflow.

When dependencies change, commit **both `backend/pyproject.toml` and `backend/uv.lock`**.

### Which files go to GitHub?

| File or folder | Commit? | Reason |
| --- | --- | --- |
| `backend/pyproject.toml` | **Yes** | Declares the project's dependencies |
| `backend/uv.lock` | **Yes** | Records resolved dependency versions |
| `backend/.venv/` | **No** | Local virtual environment; recreated by `uv sync` |
| `.env.example` | **Yes** | Safe example configuration |
| `.env` / local secret files | **No** | May contain credentials or secrets |

A long `uv.lock` file (hundreds or thousands of lines) is **normal** and should be committed.

## Everyday development workflow

### Start from the repository root

```powershell
git switch main
git pull origin main
git switch -c feature/my-task
cd backend
uv sync --extra dev
```

Use a descriptive branch name, such as `feature/authentication-agent` or `feature/alert-api`.

### Work and test

```powershell
uv run --extra dev python -m pytest
```

If a feature needs a new Python package, run `uv add package-name` from `backend/` and commit the resulting dependency-file changes.

### Commit and push your work

Return to the repository root:

```powershell
cd ..
git status
git add .
git commit -m "feat: describe the feature"
git push -u origin feature/my-task
```

Replace `feature/my-task` with your actual branch name. Open a **Pull Request** on GitHub for review before merging to `main`.

### After teammates merge changes

On your own branch, update from `main` using the team's agreed Git workflow, and run:

```powershell
cd backend
uv sync --extra dev
```

This updates your local environment to match the project's dependency files.

## Environment variables and secrets

Use `.env.example` to document required settings as integrations are added. Create local `.env` files only when needed, and **never commit API keys, passwords, access tokens, or other secrets**.

## Planned MVP scope

The architecture includes:

- Log collection and ECS normalization
- Elasticsearch log storage
- Sigma and Python-based detections
- Alert deduplication and dispatching
- Authentication, Web, and Network investigation agents
- LangGraph orchestration and an Investigation Agent
- Rule-based correlation and incident reporting
- A React SOC dashboard
- Human approval before response actions

These are **planned components**; the presence of directories does not mean the functionality is finished.

## Team conventions

- Keep `main` stable and use feature branches and Pull Requests.
- Add tests for new functionality.
- Do not commit `.venv/`, secrets, or machine-specific files.
- Add/remove Python packages through `uv`, not by hand-editing version constraints.
- Commit `pyproject.toml` and `uv.lock` together whenever dependencies change.
