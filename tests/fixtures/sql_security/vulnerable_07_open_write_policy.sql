-- VULN DB-002 DB-004
CREATE TABLE public.open_events (id uuid primary key);
ALTER TABLE public.open_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY event_write_open ON public.open_events FOR ALL TO anon USING (true) WITH CHECK (true);
GRANT INSERT, UPDATE, DELETE ON public.open_events TO anon;
