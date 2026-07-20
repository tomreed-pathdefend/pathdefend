from aws_cdk import (
    Stack,
    Duration,
    RemovalPolicy,
    aws_ec2 as ec2,
    aws_ecs as ecs,
    aws_ecs_patterns as ecs_patterns,
    aws_ecr_assets as ecr_assets,
    aws_rds as rds,
    aws_cognito as cognito,
    aws_iam as iam,
    aws_logs as logs,
    aws_s3 as s3,
    aws_sqs as sqs,
    aws_secretsmanager as secretsmanager,
    aws_route53 as route53,
    aws_certificatemanager as acm,
    aws_ssm as ssm,
)
from constructs import Construct
import os


class ComputeStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        vpc: ec2.Vpc,
        db: rds.DatabaseInstance,
        user_pool: cognito.UserPool,
        cognito_client_id: str,
        neo4j_uri: str,
        neo4j_instance: ec2.Instance,
        neo4j_secret: secretsmanager.Secret,
        scan_queue: sqs.Queue,
        **kwargs,
    ):
        super().__init__(scope, construct_id, **kwargs)

        # ── DNS + TLS ─────────────────────────────────────────────────────────
        zone = route53.HostedZone.from_lookup(self, "Zone", domain_name="pathdefend.com")

        cert = acm.Certificate(
            self, "BackendCert",
            domain_name="api.pathdefend.com",
            validation=acm.CertificateValidation.from_dns(zone),
        )

        # ECS Cluster
        cluster = ecs.Cluster(
            self, "PathDefendCluster",
            cluster_name="pathdefend",
            vpc=vpc,
            container_insights=True,
        )

        # IAM role for ECS tasks
        task_role = iam.Role(
            self, "BackendTaskRole",
            assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMReadOnlyAccess"),
            ],
        )
        if db.secret:
            db.secret.grant_read(task_role)
        neo4j_secret.grant_read(task_role)

        task_role.add_to_policy(iam.PolicyStatement(
            actions=[
                "cognito-idp:AdminGetUser",
                "cognito-idp:ListUsers",
                "cognito-idp:AdminUpdateUserAttributes",
                "cognito-idp:AdminCreateUser",
            ],
            resources=[user_pool.user_pool_arn],
        ))

        # ECS Exec — allows `aws ecs execute-command` for one-off scripts / debugging
        task_role.add_to_policy(iam.PolicyStatement(
            actions=[
                "ssmmessages:CreateControlChannel",
                "ssmmessages:CreateDataChannel",
                "ssmmessages:OpenControlChannel",
                "ssmmessages:OpenDataChannel",
            ],
            resources=["*"],
        ))

        scan_queue.grant_send_messages(task_role)

        # S3 bucket for raw scan file storage
        scan_files_bucket = s3.Bucket(
            self, "ScanFilesBucket",
            bucket_name="pathdefend-scan-files-prod",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            removal_policy=RemovalPolicy.RETAIN,
        )
        scan_files_bucket.grant_read_write(task_role)

        # SSM parameters for secrets
        agent_api_key_param = ssm.StringParameter.from_secure_string_parameter_attributes(
            self, "AgentApiKeyParam",
            parameter_name="/pathdefend/agent-api-key",
        )
        provision_secret_param = ssm.StringParameter.from_string_parameter_name(
            self, "ProvisionSecretParam",
            string_parameter_name="/pathdefend/provision-secret",
        )
        anthropic_api_key_param = ssm.StringParameter.from_secure_string_parameter_attributes(
            self, "AnthropicApiKeyParam",
            parameter_name="/pathdefend/anthropic-api-key",
        )

        # Backend Docker image
        backend_image = ecr_assets.DockerImageAsset(
            self, "BackendImage",
            directory=os.path.join(os.path.dirname(__file__), "../../backend"),
        )

        # Log group
        log_group = logs.LogGroup(
            self, "BackendLogs",
            log_group_name="/pathdefend/backend",
            retention=logs.RetentionDays.ONE_MONTH,
        )

        # Fargate service with ALB — HTTPS on 443, HTTP redirects to HTTPS
        self.backend_service = ecs_patterns.ApplicationLoadBalancedFargateService(
            self, "BackendService",
            cluster=cluster,
            service_name="pathdefend-backend",
            cpu=512,
            memory_limit_mib=1024,
            desired_count=1,
            enable_execute_command=True,
            circuit_breaker=ecs.DeploymentCircuitBreaker(rollback=True),
            task_image_options=ecs_patterns.ApplicationLoadBalancedTaskImageOptions(
                image=ecs.ContainerImage.from_docker_image_asset(backend_image),
                container_port=8000,
                task_role=task_role,
                log_driver=ecs.LogDrivers.aws_logs(
                    stream_prefix="backend",
                    log_group=log_group,
                ),
                environment={
                    "ENVIRONMENT": "production",
                    "COGNITO_REGION": self.region,
                    "COGNITO_USER_POOL_ID": user_pool.user_pool_id,
                    "COGNITO_CLIENT_ID": cognito_client_id,
                    "NEO4J_URI": f"bolt://{neo4j_uri}:7687",
                    "SQS_QUEUE_URL": scan_queue.queue_url,
                    "AI_TENANT_IDS": "0ccc1f1b-f5df-4287-a2a1-fff4dc7b0b37,e7df02f3-281e-4bcb-95d2-a6abae094a50",
                    "SCAN_STORAGE_S3_BUCKET": scan_files_bucket.bucket_name,
                },
                secrets={
                    "DB_SECRET_HOST": ecs.Secret.from_secrets_manager(db.secret, "host") if db.secret else None,
                    "DB_SECRET_PORT": ecs.Secret.from_secrets_manager(db.secret, "port") if db.secret else None,
                    "DB_SECRET_USERNAME": ecs.Secret.from_secrets_manager(db.secret, "username") if db.secret else None,
                    "DB_SECRET_PASSWORD": ecs.Secret.from_secrets_manager(db.secret, "password") if db.secret else None,
                    "DB_SECRET_DBNAME": ecs.Secret.from_secrets_manager(db.secret, "dbname") if db.secret else None,
                    "NEO4J_PASSWORD": ecs.Secret.from_secrets_manager(neo4j_secret),
                    "AGENT_API_KEYS": ecs.Secret.from_ssm_parameter(agent_api_key_param),
                    "PROVISION_SECRET": ecs.Secret.from_ssm_parameter(provision_secret_param),
                    "ANTHROPIC_API_KEY": ecs.Secret.from_ssm_parameter(anthropic_api_key_param),
                },
            ),
            public_load_balancer=True,
            certificate=cert,
            redirect_http=True,
            domain_name="api.pathdefend.com",
            domain_zone=zone,
            health_check_grace_period=Duration.seconds(60),
            idle_timeout=Duration.seconds(360),
        )

        # Health check
        self.backend_service.target_group.configure_health_check(
            path="/health",
            healthy_http_codes="200",
        )

        self.backend_sg = self.backend_service.service.connections.security_groups[0]

        # Allow backend ECS tasks to reach RDS on port 5432.
        ec2.CfnSecurityGroupIngress(
            self, "RDSIngressFromBackend",
            group_id=db.connections.security_groups[0].security_group_id,
            ip_protocol="tcp",
            from_port=5432,
            to_port=5432,
            source_security_group_id=self.backend_sg.security_group_id,
        )

        # Allow backend ECS tasks to reach Neo4j on port 7687 (Bolt) only.
        ec2.CfnSecurityGroupIngress(
            self, "Neo4jIngressFromBackend",
            group_id=neo4j_instance.connections.security_groups[0].security_group_id,
            ip_protocol="tcp",
            from_port=7687,
            to_port=7687,
            source_security_group_id=self.backend_sg.security_group_id,
        )
