from aws_cdk import (
    Stack,
    Duration,
    aws_sqs as sqs,
    aws_lambda as lambda_,
    aws_lambda_event_sources as lambda_event_sources,
    aws_ec2 as ec2,
    aws_rds as rds,
    aws_logs as logs,
    aws_ecr_assets as ecr_assets,
    aws_secretsmanager as secretsmanager,
    aws_iam as iam,
)
from constructs import Construct
import os


class QueueStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        vpc: ec2.Vpc,
        db: rds.DatabaseInstance,
        neo4j_uri: str,
        neo4j_secret: secretsmanager.Secret,
        neo4j_instance: ec2.Instance,
        **kwargs,
    ):
        super().__init__(scope, construct_id, **kwargs)

        # ── Dead-letter queue ─────────────────────────────────────────────────
        dlq = sqs.Queue(
            self, "ScanJobsDLQ",
            queue_name="pathdefend-scan-jobs-dlq",
            retention_period=Duration.days(14),
        )

        # ── Main scan jobs queue ──────────────────────────────────────────────
        self.queue = sqs.Queue(
            self, "ScanJobsQueue",
            queue_name="pathdefend-scan-jobs",
            visibility_timeout=Duration.seconds(360),
            dead_letter_queue=sqs.DeadLetterQueue(max_receive_count=3, queue=dlq),
        )

        # ── Lambda security group ─────────────────────────────────────────────
        lambda_sg = ec2.SecurityGroup(
            self, "ScanWorkerSG",
            vpc=vpc,
            security_group_name="pathdefend-scan-worker-sg",
            description="Security group for scan-worker Lambda",
            allow_all_outbound=True,
        )

        # Allow Lambda → RDS port 5432
        ec2.CfnSecurityGroupIngress(
            self, "RDSIngressFromLambda",
            group_id=db.connections.security_groups[0].security_group_id,
            ip_protocol="tcp",
            from_port=5432,
            to_port=5432,
            source_security_group_id=lambda_sg.security_group_id,
        )

        # Allow Lambda → Neo4j port 7687 (Bolt)
        ec2.CfnSecurityGroupIngress(
            self, "Neo4jIngressFromLambda",
            group_id=neo4j_instance.connections.security_groups[0].security_group_id,
            ip_protocol="tcp",
            from_port=7687,
            to_port=7687,
            source_security_group_id=lambda_sg.security_group_id,
        )

        # ── Lambda log group ──────────────────────────────────────────────────
        log_group = logs.LogGroup(
            self, "ScanWorkerLogs",
            log_group_name="/pathdefend/scan-worker",
            retention=logs.RetentionDays.ONE_MONTH,
        )

        # ── Lambda Docker image ───────────────────────────────────────────────
        worker_image = lambda_.DockerImageCode.from_image_asset(
            directory=os.path.join(os.path.dirname(__file__), "../../lambda/scan_worker"),
            platform=ecr_assets.Platform.LINUX_AMD64,
        )

        # ── Lambda function ───────────────────────────────────────────────────
        scan_worker = lambda_.DockerImageFunction(
            self, "ScanWorker",
            function_name="pathdefend-scan-worker",
            code=worker_image,
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
            security_groups=[lambda_sg],
            timeout=Duration.seconds(300),
            memory_size=512,
            environment={
                "DB_SECRET_ARN": db.secret.secret_arn if db.secret else "",
                "NEO4J_URI": f"bolt://{neo4j_uri}:7687",
                "NEO4J_SECRET_ARN": neo4j_secret.secret_arn,
            },
            log_group=log_group,
        )

        # Grant Lambda permission to read DB and Neo4j secrets
        if db.secret:
            db.secret.grant_read(scan_worker)
        neo4j_secret.grant_read(scan_worker)

        # Grant Lambda permission to assume customer-provided IAM roles for scanning
        scan_worker.add_to_role_policy(iam.PolicyStatement(
            actions=["sts:AssumeRole"],
            resources=["*"],  # customer role ARNs are runtime values, not known at deploy time
        ))

        # ── SQS → Lambda event source ─────────────────────────────────────────
        scan_worker.add_event_source(
            lambda_event_sources.SqsEventSource(
                self.queue,
                batch_size=1,
                max_concurrency=5,
            )
        )
