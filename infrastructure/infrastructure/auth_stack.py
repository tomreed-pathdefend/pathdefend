from aws_cdk import (
    Stack,
    Duration,
    RemovalPolicy,
    aws_cognito as cognito,
    aws_lambda as lambda_,
    aws_ssm as ssm,
)
from constructs import Construct
import os


class AuthStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, backend_url: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        # Pre Sign-up Lambda — blocks personal email domains
        pre_signup_fn = lambda_.Function(
            self, "PreSignupFn",
            function_name="pathdefend-pre-signup",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.handler",
            code=lambda_.Code.from_asset(
                os.path.join(os.path.dirname(__file__), "../../lambda/pre_signup")
            ),
            timeout=Duration.seconds(5),
        )

        # Post Confirmation Lambda — provisions tenant after email verification
        post_confirmation_fn = lambda_.Function(
            self, "PostConfirmationFn",
            function_name="pathdefend-post-confirmation",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.handler",
            code=lambda_.Code.from_asset(
                os.path.join(os.path.dirname(__file__), "../../lambda/post_confirmation")
            ),
            timeout=Duration.seconds(30),
            environment={
                "BACKEND_URL": backend_url,
                "PROVISION_SECRET": ssm.StringParameter.value_for_string_parameter(
                    self, "/pathdefend/provision-secret"
                ),
            },
        )

        self.user_pool = cognito.UserPool(
            self, "PathDefendUserPool",
            user_pool_name="pathdefend-users",
            self_sign_up_enabled=True,
            sign_in_aliases=cognito.SignInAliases(email=True),
            auto_verify=cognito.AutoVerifiedAttrs(email=True),
            email=cognito.UserPoolEmail.with_ses(
                from_email="noreply@pathdefend.com",
                from_name="PathDefend",
                ses_region="us-west-2",
                ses_verified_domain="pathdefend.com",
            ),
            password_policy=cognito.PasswordPolicy(
                min_length=12,
                require_lowercase=True,
                require_uppercase=True,
                require_digits=True,
                require_symbols=True,
            ),
            mfa=cognito.Mfa.OPTIONAL,
            mfa_second_factor=cognito.MfaSecondFactor(otp=True, sms=False),
            account_recovery=cognito.AccountRecovery.EMAIL_ONLY,
            removal_policy=RemovalPolicy.DESTROY,
            standard_attributes=cognito.StandardAttributes(
                email=cognito.StandardAttribute(required=True, mutable=True),
                fullname=cognito.StandardAttribute(required=False, mutable=True),
            ),
            custom_attributes={
                "tenant_id": cognito.StringAttribute(mutable=False),
                "role": cognito.StringAttribute(mutable=True),
                "company_name": cognito.StringAttribute(mutable=True),
            },
            lambda_triggers=cognito.UserPoolTriggers(
                pre_sign_up=pre_signup_fn,
                post_confirmation=post_confirmation_fn,
            ),
        )

        # App client for frontend
        self.user_pool_client = cognito.UserPoolClient(
            self, "PathDefendWebClient",
            user_pool=self.user_pool,
            user_pool_client_name="pathdefend-web-client",
            auth_flows=cognito.AuthFlow(
                user_password=True,
                user_srp=True,
                admin_user_password=True,
            ),
            o_auth=cognito.OAuthSettings(
                flows=cognito.OAuthFlows(authorization_code_grant=True),
                scopes=[cognito.OAuthScope.EMAIL, cognito.OAuthScope.OPENID, cognito.OAuthScope.PROFILE],
            ),
            access_token_validity=Duration.hours(1),
            refresh_token_validity=Duration.days(30),
        )

        # Domain for hosted UI
        self.user_pool_domain = cognito.UserPoolDomain(
            self, "PathDefendDomain",
            user_pool=self.user_pool,
            cognito_domain=cognito.CognitoDomainOptions(
                domain_prefix="pathdefend-auth"
            ),
        )

        # Resource server for API scopes
        self.resource_server = cognito.UserPoolResourceServer(
            self, "PathDefendResourceServer",
            user_pool=self.user_pool,
            identifier="pathdefend-api",
            scopes=[
                cognito.ResourceServerScope(scope_name="read", scope_description="Read access"),
                cognito.ResourceServerScope(scope_name="write", scope_description="Write access"),
                cognito.ResourceServerScope(scope_name="admin", scope_description="Admin access"),
            ],
        )
