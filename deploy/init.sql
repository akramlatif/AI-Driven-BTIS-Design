\getenv password BTIS_DB_PASSWORD
CREATE ROLE btis_api LOGIN PASSWORD :'password';
GRANT CONNECT ON DATABASE btis TO btis_api;
GRANT USAGE, CREATE ON SCHEMA public TO btis_api;
