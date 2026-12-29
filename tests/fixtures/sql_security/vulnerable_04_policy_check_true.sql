-- VULN DB-002
CREATE TABLE public.public_uploads (id uuid primary key);
ALTER TABLE public.public_uploads ENABLE ROW LEVEL SECURITY;
CREATE POLICY open_uploads ON public.public_uploads FOR INSERT TO PUBLIC WITH CHECK (true);
