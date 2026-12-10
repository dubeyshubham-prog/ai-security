FROM python:3.12-slim

WORKDIR /app

# WeasyPrint runtime dependencies for PDF report export
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libgdk-pixbuf-2.0-0 libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY attacks ./attacks
COPY targets ./targets
COPY demo_target ./demo_target
COPY sentinel.html ./sentinel.html
COPY run.py ./run.py

RUN mkdir -p /app/runs /app/reports_out

EXPOSE 9000

CMD ["sh", "-c", "uvicorn app.api.main:app --host 0.0.0.0 --port ${PORT:-9000}"]
