FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/sentinelx

RUN groupadd --system --gid 10001 sentinelx \
    && useradd --system --uid 10001 --gid sentinelx --create-home --home-dir /home/sentinelx sentinelx \
    && mkdir -p /data \
    && chown sentinelx:sentinelx /data

WORKDIR /app

COPY requirements-runtime.txt ./
RUN pip install --no-cache-dir --requirement requirements-runtime.txt

COPY --chown=sentinelx:sentinelx \
    sentinelx_unified_gateway.py \
    sentinelx_mfa.py \
    sentinelx_admin.py \
    sentinelx_demo_forward.py \
    sentinelx_live_dashboard.py \
    sentinelx_ui.py \
    sentinelx_backup.py \
    simulate_attack.py \
    xgb_model_light.pkl \
    ueba_model.pkl \
    ueba_model_v2.pkl \
    ./
COPY --chown=sentinelx:sentinelx sentinelx_gateway ./sentinelx_gateway
COPY --chown=sentinelx:sentinelx sentinelx_model_evaluation ./sentinelx_model_evaluation
COPY --chown=sentinelx:sentinelx .streamlit ./.streamlit

USER sentinelx
EXPOSE 8001 8501

CMD ["python", "-m", "uvicorn", "sentinelx_unified_gateway:app", "--host", "0.0.0.0", "--port", "8001", "--proxy-headers", "--forwarded-allow-ips=*"]
