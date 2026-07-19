import aws_cdk as cdk
from aws_cdk import (
    Stack,
    Duration,
    RemovalPolicy,
    aws_ec2 as ec2,
    aws_rds as rds,
    aws_secretsmanager as secretsmanager,
)
from constructs import Construct


class DataStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, vpc: ec2.Vpc, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        # RDS PostgreSQL
        self.db = rds.DatabaseInstance(
            self, "PathDefendDB",
            engine=rds.DatabaseInstanceEngine.postgres(
                version=rds.PostgresEngineVersion.VER_16
            ),
            instance_type=ec2.InstanceType.of(
                ec2.InstanceClass.T3, ec2.InstanceSize.MICRO
            ),
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
            database_name="pathdefend",
            multi_az=False,
            allocated_storage=20,
            max_allocated_storage=100,
            deletion_protection=False,
            removal_policy=RemovalPolicy.DESTROY,
            backup_retention=Duration.days(7),
            credentials=rds.Credentials.from_generated_secret("pathdefend_admin"),
        )

        # Neo4j on EC2 (Community Edition)
        neo4j_key = ec2.KeyPair(self, "Neo4jKeyPair", key_pair_name="pathdefend-neo4j-key")

        neo4j_sg = ec2.SecurityGroup(
            self, "Neo4jSG",
            vpc=vpc,
            description="Neo4j security group",
            allow_all_outbound=True,
        )
        # Ingress rules will be added from ComputeStack to avoid open 0.0.0.0/0 rules

        # Store Neo4j password in Secrets Manager
        self.neo4j_secret = secretsmanager.Secret(
            self, "Neo4jSecret",
            secret_name="pathdefend/neo4j-password",
            secret_string_value=cdk.SecretValue.unsafe_plain_text("PathDefend!"),
        )

        neo4j_user_data = ec2.UserData.for_linux()
        neo4j_user_data.add_commands(
            "apt-get update -y",
            "apt-get install -y wget gnupg",
            "wget -O - https://debian.neo4j.com/neotechnology.gpg.key | apt-key add -",
            'echo "deb https://debian.neo4j.com stable latest" > /etc/apt/sources.list.d/neo4j.list',
            "apt-get update -y",
            "apt-get install -y neo4j",
            # Set password before first start so neo4j-admin bakes it in
            "neo4j-admin dbms set-initial-password 'PathDefend!'",
            # Allow remote connections
            "sed -i 's/#server.default_listen_address=0.0.0.0/server.default_listen_address=0.0.0.0/' /etc/neo4j/neo4j.conf",
            "systemctl enable neo4j",
            "systemctl start neo4j",
        )

        self.neo4j_instance = ec2.Instance(
            self, "Neo4jInstance",
            instance_type=ec2.InstanceType.of(
                ec2.InstanceClass.T3, ec2.InstanceSize.MEDIUM
            ),
            machine_image=ec2.MachineImage.generic_linux({
                "us-west-2": "ami-00a38ad69f8c44451",
            }),
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
            security_group=neo4j_sg,
            key_pair=neo4j_key,
            user_data=neo4j_user_data,
            user_data_causes_replacement=True,
            block_devices=[
                ec2.BlockDevice(
                    device_name="/dev/sda1",
                    volume=ec2.BlockDeviceVolume.ebs(50),
                )
            ],
        )
