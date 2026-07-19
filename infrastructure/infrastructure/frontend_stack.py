from aws_cdk import (
    Stack,
    Duration,
    aws_ec2 as ec2,
    aws_ecs as ecs,
    aws_ecs_patterns as ecs_patterns,
    aws_ecr_assets as ecr_assets,
    aws_logs as logs,
    aws_route53 as route53,
    aws_route53_targets as route53_targets,
    aws_certificatemanager as acm,
)
from constructs import Construct
import os


class FrontendStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        vpc: ec2.Vpc,
        cognito_user_pool_id: str,
        cognito_client_id: str,
        backend_url: str,
        **kwargs,
    ):
        super().__init__(scope, construct_id, **kwargs)

        # ── DNS + TLS ─────────────────────────────────────────────────────────
        zone = route53.HostedZone.from_lookup(self, "Zone", domain_name="pathdefend.com")

        cert = acm.Certificate(
            self, "FrontendCert",
            domain_name="app.pathdefend.com",
            subject_alternative_names=["pathdefend.com", "www.pathdefend.com"],
            validation=acm.CertificateValidation.from_dns(zone),
        )

        # ECS Cluster
        cluster = ecs.Cluster(
            self, "FrontendCluster",
            cluster_name="pathdefend-frontend",
            vpc=vpc,
        )

        # Frontend Docker image — NEXT_PUBLIC_* vars baked in at build time.
        # Use linux/arm64 — native build on Apple Silicon (no QEMU), and
        # ARM64 Fargate tasks are cheaper than x86_64.
        frontend_image = ecr_assets.DockerImageAsset(
            self, "FrontendImage",
            directory=os.path.join(os.path.dirname(__file__), "../../frontend"),
            platform=ecr_assets.Platform.LINUX_ARM64,
            build_args={
                "NEXT_PUBLIC_COGNITO_USER_POOL_ID": cognito_user_pool_id,
                "NEXT_PUBLIC_COGNITO_CLIENT_ID": cognito_client_id,
                "NEXT_PUBLIC_API_URL": f"{backend_url}/api/v1",
            },
        )

        # Log group
        log_group = logs.LogGroup(
            self, "FrontendLogs",
            log_group_name="/pathdefend/frontend",
            retention=logs.RetentionDays.ONE_MONTH,
        )

        # Fargate service with ALB — HTTPS on 443, HTTP redirects to HTTPS
        self.frontend_service = ecs_patterns.ApplicationLoadBalancedFargateService(
            self, "FrontendService",
            cluster=cluster,
            service_name="pathdefend-frontend",
            cpu=512,
            memory_limit_mib=1024,
            desired_count=1,
            runtime_platform=ecs.RuntimePlatform(
                cpu_architecture=ecs.CpuArchitecture.ARM64,
                operating_system_family=ecs.OperatingSystemFamily.LINUX,
            ),
            circuit_breaker=ecs.DeploymentCircuitBreaker(rollback=True),
            task_image_options=ecs_patterns.ApplicationLoadBalancedTaskImageOptions(
                image=ecs.ContainerImage.from_docker_image_asset(frontend_image),
                container_port=3000,
                log_driver=ecs.LogDrivers.aws_logs(
                    stream_prefix="frontend",
                    log_group=log_group,
                ),
                environment={
                    "NODE_ENV": "production",
                },
            ),
            public_load_balancer=True,
            certificate=cert,
            redirect_http=True,
            domain_name="app.pathdefend.com",
            domain_zone=zone,
            health_check_grace_period=Duration.seconds(60),
        )

        # Health check on root path
        self.frontend_service.target_group.configure_health_check(
            path="/",
            healthy_http_codes="200-399",
        )

        # Point root domain and www to the same ALB
        alb_target = route53_targets.LoadBalancerTarget(self.frontend_service.load_balancer)

        route53.ARecord(
            self, "RootAlias",
            zone=zone,
            target=route53.RecordTarget.from_alias(alb_target),
        )

        route53.ARecord(
            self, "WwwAlias",
            zone=zone,
            record_name="www",
            target=route53.RecordTarget.from_alias(alb_target),
        )

        self.frontend_url = "https://app.pathdefend.com"
