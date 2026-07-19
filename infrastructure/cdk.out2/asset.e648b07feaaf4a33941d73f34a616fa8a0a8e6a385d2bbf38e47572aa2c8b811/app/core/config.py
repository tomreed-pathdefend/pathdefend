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

    # Agent API — comma-separated list of valid API keys for Local Stack agents
    agent_api_keys: str = ""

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
