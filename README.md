# Codebreaker

An early-stage security analysis agent: a FastAPI backend that runs security tools, and a web console that streams the results.

> **Warning:** run this locally only. The API has no authentication, allows all origins, and sends requests to whatever target it is given. Only scan code and systems you own or have permission to test.

## What it does

| Tool | Purpose |
|---|---|
| `osv_dependency_scan` | Checks `requirements.txt` or `package.json` against OSV.dev |
| `gitleaks_secret_scan` | Looks for committed secrets (needs Gitleaks) |
| `semgrep_static_scan` | Static analysis (needs Semgrep) |
| `authz_probe` | Read-only checks for missing authorization |

With an LLM API key set, an agent calls these tools and reports findings. All tools also run without a key. Related findings are linked using simple rules.

## Run the backend

With Docker (includes Gitleaks and Semgrep):

```bash
cd backend
docker build -t codebreaker .
docker run -p 127.0.0.1:8000:8000 -e GROQ_API_KEY=your_key codebreaker
```

Without Docker (Python 3.11; install Gitleaks and Semgrep yourself):

```bash
cd backend
pip install -r requirements.txt
export GROQ_API_KEY=your_key   # optional
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Optional settings: `LLM_API_KEY`, `LLM_BASE_URL` (full chat completions URL), `LLM_MODEL`.

## Run the web console

```bash
npm install
npm run dev
```

It connects to `http://localhost:8000`. Set `VITE_API_URL` to change this.

## Add a tool

1. Create a file in `backend/app/tools/` with a class that extends `Tool` (see `base.py`).
2. Define `name`, `description`, `schema` and an async `run` method that returns a list of findings.
3. Register it in `backend/app/routers/scan.py`.

## License

MIT. See [LICENSE](LICENSE).
