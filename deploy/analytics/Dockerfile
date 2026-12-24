FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir 'psycopg[binary]==3.2.3' neo4j==5.28.5 PyYAML==6.0.2 fastapi==0.115.12 pydantic==2.11.5 uvicorn==0.34.2
USER 10001:10001
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "-B"]
COPY verify.py /app/verify.py
