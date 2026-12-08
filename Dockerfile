# CDS Quantum Readiness Toolkit
# Build:  docker build -t qready .
# CLI:    docker run --rm -v "$PWD:/work" qready scan --code /work/src --out /work/report
# Web UI: docker run --rm -p 8501:8501 --entrypoint streamlit qready run /app/app.py --server.address 0.0.0.0
FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md app.py ./
COPY qready ./qready
COPY assets ./assets
RUN pip install --no-cache-dir ".[ui]"
WORKDIR /work
ENTRYPOINT ["qready"]
