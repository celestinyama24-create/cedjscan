-- VULN DB-002
CREATE TABLE public.public_notes (id uuid primary key);
ALTER TABLE public.public_notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY open_notes ON public.public_notes FOR SELECT TO anon USING (true);
