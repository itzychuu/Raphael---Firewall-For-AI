# RAPHAEL — Milestone 3: Deployment Readiness Report

- **Dependencies**: [`requirements.txt`](file:///d:/RAPHAEL/requirements.txt) constrains all runtime and test dependencies including `PyJWT>=2.8.0,<3.0.0`.
- **Containerization**: [`Dockerfile`](file:///d:/RAPHAEL/Dockerfile) (non-root user `raphael`, `python:3.12-slim`, built-in `HEALTHCHECK` against `/health/live`, single worker `--workers 1`) and [`docker-compose.yml`](file:///d:/RAPHAEL/docker-compose.yml) (persistent `raphael_data:/app/data` volume, `RAPHAEL_OLLAMA_URL` configuration).
- **Production Startup**: `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1` with `RAPHAEL_ENV=production`, `RAPHAEL_AUTH_MODE=jwt`, `RAPHAEL_JWT_SECRET`, and `RAPHAEL_SECRET_KEY`.
- **Offline Test Independence**: All offline tests run without Docker or a live Ollama server.
