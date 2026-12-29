DROP TABLE IF EXISTS application_domains;

ALTER TABLE deployments
    DROP CONSTRAINT IF EXISTS deployments_id_application_environment_domain_key;

ALTER TABLE environments
    DROP CONSTRAINT IF EXISTS environments_id_application_server_domain_key;

ALTER TABLE servers
    DROP CONSTRAINT IF EXISTS servers_id_organization_domain_key;
