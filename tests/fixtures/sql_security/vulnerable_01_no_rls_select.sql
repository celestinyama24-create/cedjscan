-- VULN DB-001
CREATE TABLE public.customer_records (id uuid primary key);
GRANT SELECT ON public.customer_records TO anon;
