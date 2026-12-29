DROP TABLE github_installation_states;
DROP TABLE github_push_triggers;
DROP TABLE github_webhook_events;
DROP TABLE application_github_repositories;
DROP TABLE github_installations;
ALTER TABLE environments
    DROP CONSTRAINT environments_id_application_id_key;
