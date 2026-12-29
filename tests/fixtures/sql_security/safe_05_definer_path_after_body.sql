-- SAFE
CREATE FUNCTION public.safe_update()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE public.audit SET touched_at = now();
END;
$$
SECURITY DEFINER
SET search_path = public, pg_temp;
