import json
import os
import boto3


def enqueue_scan(scan_id: str, tenant_id: str, provider: str, config: dict) -> None:
    """Send a scan job to the SQS queue. No-ops gracefully if queue URL is unset."""
    queue_url = os.environ.get("SQS_QUEUE_URL")
    if not queue_url:
        print(f"[queue] SQS_QUEUE_URL not set — skipping enqueue for scan {scan_id}")
        return

    sqs = boto3.client("sqs", region_name=os.environ.get("AWS_REGION", "us-west-2"))
    sqs.send_message(
        QueueUrl=queue_url,
        MessageBody=json.dumps({
            "scan_id": scan_id,
            "tenant_id": tenant_id,
            "provider": provider,
            "config": config,
        }),
    )
    print(f"[queue] Enqueued scan {scan_id} ({provider})")
