-- VULN DB-001 DB-004
CREATE TABLE public.open_orders (id uuid primary key);
GRANT ALL PRIVILEGES ON TABLE public.open_orders TO PUBLIC;
