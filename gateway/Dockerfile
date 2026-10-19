FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/nexo
WORKDIR /app
COPY gateway/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /home/nexo/.local/share/fastmcp /data \
    && chown -R 10001:10001 /home/nexo /data
# Source files may be checked out with umask 077; the non-root runtime must read them.
COPY --chmod=0644 gateway/server.py gateway/auth.py gateway/agent_api.py gateway/device_registry.py gateway/file_jobs.py gateway/terminal_jobs.py gateway/terminal_policy.py gateway/terminal_audit.py gateway/task_approvals.py gateway/process_policy.py gateway/approval_portal.py gateway/command_requests.py gateway/command_audit.py gateway/admin_plans.py gateway/passkey_stepup.py gateway/passkey_routes.py gateway/passkey_browser.js gateway/broker_passkey_bridge.py gateway/root_sessions.py gateway/docker_tasks.py ./
USER 10001:10001
EXPOSE 8000 8001
CMD ["python", "server.py"]
