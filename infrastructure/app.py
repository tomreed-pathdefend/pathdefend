#!/usr/bin/env python3
import os
import aws_cdk as cdk

from infrastructure.networking_stack import NetworkingStack
from infrastructure.data_stack import DataStack
from infrastructure.auth_stack import AuthStack
from infrastructure.queue_stack import QueueStack
from infrastructure.compute_stack import ComputeStack
from infrastructure.frontend_stack import FrontendStack

app = cdk.App()

env = cdk.Environment(account="419869272877", region="us-west-2")

COGNITO_USER_POOL_ID = "us-west-2_l5TUKDy6P"
COGNITO_CLIENT_ID = "6i8586pad0o5p8f6vkdrt18m0j"
BACKEND_URL = "https://api.pathdefend.com"

networking = NetworkingStack(app, "PathDefendNetworking", env=env)
data = DataStack(app, "PathDefendData", vpc=networking.vpc, env=env)
auth = AuthStack(app, "PathDefendAuth", backend_url=BACKEND_URL, env=env)
queue = QueueStack(
    app, "PathDefendQueue",
    vpc=networking.vpc,
    db=data.db,
    neo4j_uri="ip-10-0-2-93.us-west-2.compute.internal",
    neo4j_secret=data.neo4j_secret,
    neo4j_instance=data.neo4j_instance,
    env=env,
)
compute = ComputeStack(
    app, "PathDefendCompute",
    vpc=networking.vpc,
    db=data.db,
    user_pool=auth.user_pool,
    cognito_client_id=COGNITO_CLIENT_ID,
    neo4j_uri="ip-10-0-2-93.us-west-2.compute.internal",
    neo4j_instance=data.neo4j_instance,
    neo4j_secret=data.neo4j_secret,
    scan_queue=queue.queue,
    env=env,
)
frontend = FrontendStack(
    app, "PathDefendFrontend",
    vpc=networking.vpc,
    cognito_user_pool_id=COGNITO_USER_POOL_ID,
    cognito_client_id=COGNITO_CLIENT_ID,
    backend_url=BACKEND_URL,
    env=env,
)

data.add_dependency(networking)
auth.add_dependency(networking)
queue.add_dependency(data)
queue.add_dependency(networking)
compute.add_dependency(queue)
compute.add_dependency(auth)
frontend.add_dependency(networking)
frontend.add_dependency(compute)

app.synth()
