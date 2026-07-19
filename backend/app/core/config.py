from pydantic_settings import BaseSettings
from pydantic import model_validator
import os


class Settings(BaseSettings):
    app_name: str = "PathDefend API"
    environment: str = "development"

    # Database — can be set directly or assembled from parts
    database_url: str = "postgresql://pathdefend_admin:password@localhost:5432/pathdefend"
    db_secret_host: str = ""
    db_secret_port: str = "5432"
    db_secret_username: str = ""
    db_secret_password: str = ""
    db_secret_dbname: str = "pathdefend"

    # Neo4j
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "neo4j"

    # Cognito
    cognito_region: str = "us-west-2"
    cognito_user_pool_id: str = ""
    cognito_client_id: str = ""

    # AWS
    aws_region: str = "us-west-2"
    scan_storage_s3_bucket: str = ""  # e.g. "pathdefend-scan-files-prod"; empty = skip S3 save

    # Agent API — comma-separated list of valid API keys for Local Stack agents
    agent_api_keys: str = ""

    # Internal provision secret (shared with Post Confirmation Lambda)
    provision_secret: str = ""

    # Anthropic
    anthropic_api_key: str = ""

    # AI / synthetic tenants — comma-separated tenant UUIDs.
    # These tenants must produce attack paths purely from real Neo4j traversal;
    # K-12 synthetic template graphs are never injected for them.
    ai_tenant_ids: str = ""

    @property
    def ai_tenant_id_set(self) -> set[str]:
        return {t.strip() for t in self.ai_tenant_ids.split(",") if t.strip()}

    @model_validator(mode="after")
    def assemble_db_url(self):
        if self.db_secret_host:
            self.database_url = (
                f"postgresql://{self.db_secret_username}:{self.db_secret_password}"
                f"@{self.db_secret_host}:{self.db_secret_port}/{self.db_secret_dbname}"
            )
        return self

    class Config:
        env_file = ".env"


settings = Settings()
