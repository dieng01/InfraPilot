DROP TABLE application_artifacts;
ALTER TABLE applications
    DROP CONSTRAINT applications_id_organization_id_artifacts_key;
