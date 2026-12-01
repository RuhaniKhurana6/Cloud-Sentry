-- AccessForge database backup (Restricted)
CREATE TABLE customers (id INT PRIMARY KEY, name TEXT, email TEXT);
INSERT INTO customers VALUES (1, 'Northwind Ltd', 'ops@northwind.example');
INSERT INTO customers VALUES (2, 'Contoso Pvt', 'it@contoso.example');
CREATE TABLE api_keys (service TEXT, key_hash TEXT);
INSERT INTO api_keys VALUES ('billing', 'sha256:9f2c...redacted');
