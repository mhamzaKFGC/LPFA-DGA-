FROM python:3.12-slim
ENV TZ=UTC PYTHONUNBUFFERED=1
WORKDIR /app
COPY core /app/core
COPY profiles /app/profiles
COPY scenarios /app/scenarios
COPY lab/client/client.py lab/client/dnswire.py /app/
ENV PYTHONPATH=/app
CMD ["python", "/app/client.py"]
