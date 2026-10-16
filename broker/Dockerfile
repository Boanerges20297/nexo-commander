FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN pip install --no-cache-dir webauthn==2.6.0 \
    && mkdir -p /etc/nexo /run/nexo-maintenance /var/lib/nexo-maintenance
COPY scripts/nexo_owner_proof.py scripts/nexo_maintenance_broker.py scripts/nexo_readonly_exec.py scripts/nexo_plan_origin.py ./
# Root can read a 0600 public-key trust file and write ONLY the explicitly
# mounted broker database/socket. Docker drops every Linux capability.
USER 0
CMD ["python","-u","nexo_maintenance_broker.py"]
