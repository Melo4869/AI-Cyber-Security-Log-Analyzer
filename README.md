# AI Security Log Analyzer - Pure Python Version

This is a second implementation of the same resume project using a different method.

Unlike the Java + PostgreSQL + pgvector version, this version uses:

- Python standard library only
- SQLite local database
- deterministic local hashing embeddings
- built-in Python HTTP server
- browser UI with HTML/CSS/JavaScript

No Maven, Docker, PostgreSQL, pgvector, or third-party Python packages are required.

## What This Project Achieves

It still implements the full project idea:

1. Build a local CVE knowledge base.
2. Convert CVE text into searchable vectors.
3. Read Linux/Web/application logs.
4. Retrieve the most similar CVEs.
5. Extract suspicious evidence lines.
6. Generate a structured security report.
7. Provide a browser UI for log upload, CVE matches, evidence, and reports.
8. Optionally call an OpenAI-compatible LLM if `OPENAI_API_KEY` is configured.

## Project Structure

```text
ai-security-log-analyzer-python/
  app.py                         backend, CLI, SQLite, retrieval, web API
  data/
    cves/                        CVE knowledge documents
    logs/                        sample log files
  static/
    index.html                   browser UI
    styles.css                   dashboard styling
    app.js                       UI logic and API requests
  .env.example                   optional LLM environment variables
  README.md
```

## Quick Start

Important: extract the zip first. Do not run `app.py` from inside the compressed zip preview.

Open PowerShell:

```powershell
cd "C:\Users\18319\Documents\New project\ai-security-log-analyzer-python"
```

Use normal Python if available:

```powershell
python app.py
```

If your machine uses the Python launcher:

```powershell
py app.py
```

Then open:

```text
http://127.0.0.1:8090
```

If you click the VS Code Run button, it will do the same thing as `python app.py`: start the browser UI on port `8090`.

You can also run the explicit setup commands:

```powershell
python app.py init
python app.py serve --port 8090
```

## Run CLI Analysis

```powershell
python app.py analyze --log data\logs\sample_apache_attack.log --top-k 4
```

or:

```powershell
py app.py analyze --log data\logs\sample_apache_attack.log --top-k 4
```

The first run creates `security_knowledge.db` automatically if it does not exist.

## Optional LLM Mode

This version can call an OpenAI-compatible chat completions API using only Python standard library networking.

PowerShell:

```powershell
$env:OPENAI_API_KEY="your API key"
$env:MODEL_NAME="gpt-4o-mini"
python app.py analyze --log data\logs\sample_apache_attack.log --top-k 4 --use-llm
```

For a compatible gateway:

```powershell
$env:OPENAI_BASE_URL="https://your-compatible-endpoint/v1"
```

In the UI, enable the `Use LLM` switch.

## How It Works

### 1. CVE Ingestion

`app.py init` reads Markdown files from `data/cves/`.

Each CVE file has this format:

```markdown
CVE: CVE-YYYY-NNNNN
Title: Vulnerability title
Severity: Critical
Affected: Affected product or version
Recommendation: Fix or mitigation
---
Attack behavior, payload patterns, log indicators, and detection notes.
```

The script parses the metadata and stores everything in SQLite.

### 2. Local Embeddings

Instead of using an online embedding model, the project uses deterministic hashing embeddings:

- tokenize the text
- hash each token with SHA-256
- map the token into a 384-dimensional vector
- normalize the vector

This makes the project easy to run on any machine.

### 3. Retrieval

When you analyze a log:

1. The log text is converted to a 384-dimensional vector.
2. Each CVE document vector is compared using cosine similarity.
3. A keyword overlap score is also calculated.
4. The final score combines vector similarity and keyword overlap.

The app returns the top CVE matches.

### 4. Report Generation

The local report includes:

- risk level
- matched evidence lines
- CVE candidates
- match scores
- remediation guidance
- Linux investigation commands

If LLM mode is enabled and an API key is available, the retrieved CVE context and raw log are sent to the model to generate a richer report.

## Add More CVEs

Create a new `.md` file inside:

```text
data/cves/
```

Then re-run:

```powershell
python app.py init
```

Append without clearing old rows:

```powershell
python app.py init --append
```

## Why This Method Is Easier

This method is better for demonstration when the computer does not have Maven, Docker, PostgreSQL, or Java dependencies installed.

Tradeoffs:

- Easier to run and submit.
- Good for interviews and demos.
- Retrieval is local and deterministic.
- Not as production-like as PostgreSQL + pgvector.
- Local hashing embeddings are simpler than real embedding models.

## Interview Explanation

You can explain this version like this:

> I also implemented a lightweight pure Python version for easy local demonstration. It uses SQLite as the local CVE knowledge base and a deterministic hashing-vector retriever instead of external embedding infrastructure. The analyzer reads raw security logs, retrieves the most relevant CVE records, extracts suspicious evidence lines, and generates a structured incident report. A built-in Python web server provides a browser dashboard for uploading logs, reviewing CVE matches, and exporting analysis results. This keeps the RAG workflow intact while removing deployment complexity.
