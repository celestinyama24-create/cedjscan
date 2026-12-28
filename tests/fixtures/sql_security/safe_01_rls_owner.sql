-- SAFE
CREATE TABLE public.customer_records (id uuid primary key, owner_id uuid not null);
ALTER TABLE public.customer_records ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.customer_records TO anon;
CREATE POLICY customer_records_owner ON public.customer_records FOR SELECT TO authenticated USING (owner_id = auth.uid());
