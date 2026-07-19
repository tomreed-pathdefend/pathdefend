from aws_cdk import (
    Stack,
    aws_ec2 as ec2,
)
from constructs import Construct


class NetworkingStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        self.vpc = ec2.Vpc(
            self, "PathDefendVPC",
            vpc_name="pathdefend-vpc",
            max_azs=2,
            nat_gateways=1,
            subnet_configuration=[
                ec2.SubnetConfiguration(
                    name="Public",
                    subnet_type=ec2.SubnetType.PUBLIC,
                    cidr_mask=24,
                ),
                ec2.SubnetConfiguration(
                    name="Private",
                    subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS,
                    cidr_mask=24,
                ),
                ec2.SubnetConfiguration(
                    name="Isolated",
                    subnet_type=ec2.SubnetType.PRIVATE_ISOLATED,
                    cidr_mask=24,
                ),
            ],
        )

        # Security group: ALB (public-facing)
        self.alb_sg = ec2.SecurityGroup(
            self, "AlbSG",
            vpc=self.vpc,
            security_group_name="pathdefend-alb-sg",
            description="ALB security group",
            allow_all_outbound=True,
        )
        self.alb_sg.add_ingress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "HTTPS")
        self.alb_sg.add_ingress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(80), "HTTP redirect")

        # Security group: ECS backend
        self.backend_sg = ec2.SecurityGroup(
            self, "BackendSG",
            vpc=self.vpc,
            security_group_name="pathdefend-backend-sg",
            description="FastAPI backend security group",
            allow_all_outbound=True,
        )
        self.backend_sg.add_ingress_rule(self.alb_sg, ec2.Port.tcp(8000), "ALB to backend")

        # Security group: RDS
        self.rds_sg = ec2.SecurityGroup(
            self, "RdsSG",
            vpc=self.vpc,
            security_group_name="pathdefend-rds-sg",
            description="RDS PostgreSQL security group",
            allow_all_outbound=False,
        )
        self.rds_sg.add_ingress_rule(self.backend_sg, ec2.Port.tcp(5432), "Backend to RDS")

        # Security group: Neo4j EC2
        self.neo4j_sg = ec2.SecurityGroup(
            self, "Neo4jSG",
            vpc=self.vpc,
            security_group_name="pathdefend-neo4j-sg",
            description="Neo4j graph database security group",
            allow_all_outbound=True,
        )
        self.neo4j_sg.add_ingress_rule(self.backend_sg, ec2.Port.tcp(7687), "Backend to Neo4j Bolt")
        self.neo4j_sg.add_ingress_rule(self.backend_sg, ec2.Port.tcp(7474), "Backend to Neo4j HTTP")
