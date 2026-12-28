-- SAFE
CREATE TABLE public.orders (id uuid primary key, owner_id uuid not null);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE ON public.orders TO authenticated;
CREATE POLICY orders_owner ON public.orders FOR ALL TO authenticated USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());
