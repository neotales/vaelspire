FROM python:3.12-alpine

WORKDIR /app
COPY deploy/docker/demo-app/server.py /app/server.py

EXPOSE 8000
CMD ["python3", "/app/server.py"]
