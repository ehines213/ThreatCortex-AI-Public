\getenv api_password API_DB_PASSWORD
CREATE ROLE tc_api LOGIN PASSWORD :'api_password' CONNECTION LIMIT 12;
ALTER ROLE tc_api SET default_transaction_read_only = on;
ALTER ROLE tc_api SET search_path = intelligence;
GRANT CONNECT ON DATABASE :"DBNAME" TO tc_api;
