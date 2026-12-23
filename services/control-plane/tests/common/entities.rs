//! The product's rows, planted as the superuser: the project, environment, secret, version, agent and grant a test
//! needs before it checks something else. One place knows their columns, so a migration changes it here only.
//!
//! ```ignore
//! let mut m = w.pg.make(org).await;
//! let env = m.place("shop", "dev").await.env;
//! let key = m.secret(env, "PAY_KEY").await;
//! let agent = m.agent("bot").await;
//! m.grant(agent, key).await;
//! ```
//!
//! Planting skips the API's permission checks, limits and audit events. A test about creating one of these calls the
//! route instead. The ids are the internal uuids; `Pg::public_id` gives the one the API answers with.

use ls_control_plane::db::sql::{self, PgConnection};
use uuid::Uuid;

/// Plants rows in one workspace, over a connection of its own.
pub struct Make {
    c: PgConnection,
    org: Uuid,
}

/// A project and one environment in it.
#[derive(Debug, Clone, Copy)]
pub struct Place {
    pub project: Uuid,
    pub env: Uuid,
}

impl super::Pg {
    /// Plant rows in the workspace `org`.
    pub async fn make(&self, org: Uuid) -> Make {
        Make {
            c: self.admin().await,
            org,
        }
    }
}

impl Make {
    /// A project. It has no environments: only `POST /v1/projects` adds the workspace's default ones.
    pub async fn project(&mut self, name: &str) -> Uuid {
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id")
            .bind(self.org)
            .bind(name)
            .fetch_one(&mut self.c)
            .await
            .unwrap()
    }

    /// An environment that is not production.
    pub async fn environment(&mut self, project: Uuid, name: &str) -> Uuid {
        self.environment_of(project, name, false).await
    }

    /// An environment marked as production.
    pub async fn production(&mut self, project: Uuid, name: &str) -> Uuid {
        self.environment_of(project, name, true).await
    }

    async fn environment_of(&mut self, project: Uuid, name: &str, production: bool) -> Uuid {
        sql::query_scalar(
            "INSERT INTO environments (org_id, project_id, name, production) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(self.org)
        .bind(project)
        .bind(name)
        .bind(production)
        .fetch_one(&mut self.c)
        .await
        .unwrap()
    }

    /// A project with one environment.
    pub async fn place(&mut self, project: &str, environment: &str) -> Place {
        let project = self.project(project).await;
        let env = self.environment(project, environment).await;
        Place { project, env }
    }

    /// A secret's name in the environment `env`, with no value yet: see [`Self::version`].
    pub async fn secret(&mut self, env: Uuid, name: &str) -> Uuid {
        sql::query_scalar(
            "INSERT INTO secrets (org_id, project_id, environment_id, name) \
             SELECT org_id, project_id, id, $3 FROM environments WHERE org_id = $1 AND id = $2 RETURNING id",
        )
        .bind(self.org)
        .bind(env)
        .bind(name)
        .fetch_one(&mut self.c)
        .await
        .unwrap()
    }

    /// A decoy (a honey secret) in the environment `env`, with no value yet.
    pub async fn decoy(&mut self, env: Uuid, name: &str) -> Uuid {
        sql::query_scalar(
            "INSERT INTO secrets (org_id, project_id, environment_id, name, kind) \
             SELECT org_id, project_id, id, $3, 'honey' FROM environments WHERE org_id = $1 AND id = $2 RETURNING id",
        )
        .bind(self.org)
        .bind(env)
        .bind(name)
        .fetch_one(&mut self.c)
        .await
        .unwrap()
    }

    /// Version `version` of a secret, sealed as the gateway seals one in shape only: the bytes open to nothing.
    pub async fn version(&mut self, secret: Uuid, version: i32) {
        sql::query(
            "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
             VALUES ($1, $2, $3, $4, $5, 'gateway:v1')",
        )
        .bind(self.org)
        .bind(secret)
        .bind(version)
        .bind(vec![u8::try_from(version).unwrap(); 60])
        .bind(vec![9u8; 80])
        .execute(&mut self.c)
        .await
        .unwrap();
    }

    /// An agent identity: an agent that belongs to no user, with no enrollment secret.
    pub async fn agent(&mut self, name: &str) -> Uuid {
        sql::query_scalar("INSERT INTO agents (org_id, name) VALUES ($1, $2) RETURNING id")
            .bind(self.org)
            .bind(name)
            .fetch_one(&mut self.c)
            .await
            .unwrap()
    }

    /// A user's agent, as one connected from an MCP client by `owner` is.
    pub async fn user_agent(&mut self, name: &str, owner: Uuid) -> Uuid {
        let agent = self.agent(name).await;
        // The database makes the person who connected it the agent's owner (`agent_owner_from_profile`).
        sql::query(
            "INSERT INTO agent_profiles (org_id, agent_id, connected_by, connected_at) VALUES ($1, $2, $3, now())",
        )
        .bind(self.org)
        .bind(agent)
        .bind(owner)
        .execute(&mut self.c)
        .await
        .unwrap();
        agent
    }

    /// Lets `agent` use one secret through the gateway, with no end.
    pub async fn grant(&mut self, agent: Uuid, secret: Uuid) -> Uuid {
        sql::query_scalar(
            "INSERT INTO agent_grants (org_id, agent_id, secret_id) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(self.org)
        .bind(agent)
        .bind(secret)
        .fetch_one(&mut self.c)
        .await
        .unwrap()
    }
}
