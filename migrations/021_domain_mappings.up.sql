ALTER TABLE servers
    ADD CONSTRAINT servers_id_organization_domain_key UNIQUE (id, organization_id);

ALTER TABLE environments
    ADD CONSTRAINT environments_id_application_server_domain_key UNIQUE (id, application_id, server_id);

ALTER TABLE deployments
    ADD CONSTRAINT deployments_id_application_environment_domain_key UNIQUE (id, application_id, environment_id);

CREATE TABLE application_domains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    application_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    deployment_id UUID NOT NULL,
    server_id UUID NOT NULL,
    hostname VARCHAR(253) NOT NULL UNIQUE,
    challenge_token VARCHAR(128) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending_dns'
        CHECK (status IN ('pending_dns', 'provisioning', 'active', 'removing', 'failed')),
    agent_job_id UUID REFERENCES jobs(id) ON DELETE SET NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT application_domains_application_org_fkey
        FOREIGN KEY (application_id, organization_id)
        REFERENCES applications(id, organization_id),
    CONSTRAINT application_domains_environment_application_server_fkey
        FOREIGN KEY (environment_id, application_id, server_id)
        REFERENCES environments(id, application_id, server_id),
    CONSTRAINT application_domains_deployment_application_environment_fkey
        FOREIGN KEY (deployment_id, application_id, environment_id)
        REFERENCES deployments(id, application_id, environment_id),
    CONSTRAINT application_domains_server_org_fkey
        FOREIGN KEY (server_id, organization_id)
        REFERENCES servers(id, organization_id),
    UNIQUE (application_id, hostname)
);

CREATE INDEX idx_application_domains_org_app ON application_domains(organization_id, application_id);
