FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY contracts ./contracts
COPY src ./src

RUN useradd --create-home --shell /bin/sh appuser
USER appuser

EXPOSE 8081

CMD ["uvicorn", "eventshield.main:app", "--host", "0.0.0.0", "--port", "8081"]
