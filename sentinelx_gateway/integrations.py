"""Optional SOAR and RabbitMQ integration scheduling."""
import json
import os

import requests


def trigger_n8n_soar(event_type, ip, username, risk_score, decision, logger):
    url = os.getenv(
        "SENTINELX_SOAR_URL",
        "http://127.0.0.1:5678/webhook/sentinelx-alert",
    )
    try:
        response = requests.post(
            url,
            json={
                "event_type": event_type,
                "ip": ip,
                "username": username,
                "score": risk_score,
                "decision": decision,
            },
            timeout=3,
        )
        response.raise_for_status()
    except requests.RequestException:
        logger.error("SOAR delivery failed.")


def publish_to_rabbitmq(event_data, logger):
    connection = None
    try:
        import pika

        parameters = pika.ConnectionParameters(
            host=os.getenv("SENTINELX_RABBITMQ_HOST", "127.0.0.1"),
            connection_attempts=1,
            socket_timeout=3,
            stack_timeout=5,
            blocked_connection_timeout=3,
        )
        connection = pika.BlockingConnection(parameters)
        channel = connection.channel()
        channel.queue_declare(queue="iam_risk_logs")
        channel.basic_publish(
            exchange="",
            routing_key="iam_risk_logs",
            body=json.dumps(event_data),
        )
    except Exception:
        logger.exception("RabbitMQ publishing failed.")
    finally:
        if connection is not None and connection.is_open:
            try:
                connection.close()
            except Exception:
                logger.error("RabbitMQ connection close failed.")


def schedule_integrations(
    tasks,
    event,
    blocked,
    *,
    enable_soar,
    enable_rabbitmq,
    logger,
):
    if enable_rabbitmq:
        tasks.add_task(publish_to_rabbitmq, event, logger)
    if blocked and enable_soar:
        tasks.add_task(
            trigger_n8n_soar,
            event["event_type"],
            event["ip"],
            event["username"],
            event["risk_score"],
            event["decision"],
            logger,
        )
