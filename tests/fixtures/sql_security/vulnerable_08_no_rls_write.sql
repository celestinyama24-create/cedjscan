-- VULN DB-001 DB-004
CREATE TABLE public.admin_settings (id uuid primary key, value text);
GRANT INSERT, UPDATE ON public.admin_settings TO anon;
