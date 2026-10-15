FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/nexo
WORKDIR /app
COPY gateway/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /home/nexo/.local/share/fastmcp \
    && chown -R 10001:10001 /home/nexo
COPY gateway/server.py gateway/auth.py ./
USER 10001:10001
EXPOSE 8000
CMD ["python", "server.py"]
