-- SAFE
CREATE TABLE public.metrics (id uuid primary key);
ALTER TABLE public.metrics ENABLE ROW LEVEL SECURITY;
CREATE POLICY metrics_authenticated ON public.metrics FOR SELECT TO authenticated USING (true);
