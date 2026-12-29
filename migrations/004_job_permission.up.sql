INSERT INTO permissions (code, description)
VALUES ('job.read', 'View background jobs')
ON CONFLICT (code) DO NOTHING;
